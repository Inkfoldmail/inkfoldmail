//! The rules around [`opaque`] (`scr/060-http-binding.md`, decision 5): which logins are open,
//! how a missing or damaged record is hidden from the client, how a password is changed, how long a device
//! must wait before it may guess again, and how many guesses an account has (`scr/103-guess-limits-of-the-login-service.md`).
//!
//! A login gives a fact, [`LoggedIn`], and no token. The caller, in one transaction, reads the stored record
//! again, calls [`LoggedIn::confirm`] with it, and makes and stores the tokens. Then it gives the
//! [`Confirmed`] to [`Logins::tokens_stored`]. With another record, or none, the answer is *login failed*.
//! That ends every login that a password change crossed.
//!
//! **Every `now` is in seconds of a monotonic clock**, read while the caller holds its lock on [`Logins`]. It
//! stands for no date.
//!
//! No clock, no I/O, no log line. **Not reviewed by a cryptographer** (spec B6.9).

use std::collections::BTreeMap;

use inkfold_wire::{AccountId, DeviceId};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::opaque::{
    self, KE1_LEN, KE2_LEN, KE3_LEN, LoginState, RECORD_LEN, REGISTRATION_REQUEST_LEN,
    REGISTRATION_RESPONSE_LEN, ServerSetup,
};

#[cfg(test)]
mod tests;

/// Spec B5.7: "capped at 15 minutes and never permanent".
const LONGEST_WAIT: u64 = 900;

/// The budget of an account (SCR-103, section 3).
const TRIES: u64 = 22;
/// One try comes back every 450 s.
const TRY_SECONDS: u64 = 450;

/// What is kept for a device goes this long after its last start. **Not to be lowered without the sum of SCR-103,
/// section 3:** a thief whose device rests loses his count, and a rest shorter than 8,877 s would pay.
const REST: u64 = 9_900;

/// The ceilings of the two maps. The least are 4,000 and 314 (SCR-103); `plan/status/T22d7.md` has the bytes.
const MOST_DEVICES: usize = 16_384;
const MOST_BUDGETS: usize = 4_096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The device must wait, or the budget of the account is empty. The longer time of the two, 1 to 900 seconds.
    Wait(u64),
    /// Neither of them, but a map is at its ceiling and has no entry for this device or account. The seconds until
    /// the next entry goes, 1 to 900. For the client it is a wait like any other.
    Full(u64),
    /// The client's message is malformed. Nothing was evaluated, so it does not count as a start.
    Malformed,
    /// No open login, one that is too old, or a wrong KE3. The caller cannot tell them apart either.
    LoginFailed,
    /// Our fault: a damaged setup, or no randomness.
    Internal,
}

/// The answer to a login start.
#[must_use]
pub struct Started {
    pub ke2: [u8; KE2_LEN],
    /// For the caller to count. **The client must not learn it**, not even as another status.
    pub damaged_record: bool,
}

/// This device logged in, with the record that its start used. Only [`Logins::login_finish`] makes one.
/// Tokens need a [`Confirmed`].
#[must_use]
pub struct LoggedIn {
    account: AccountId,
    device: DeviceId,
    record_sha256: [u8; 32],
}

impl LoggedIn {
    #[must_use]
    pub fn account(&self) -> AccountId {
        self.account
    }

    /// Compares `stored`, the record of [`Self::account`] that is stored now, with the one that the start used.
    /// **Call it inside the transaction that makes the tokens, with the record read in that transaction.** No
    /// type can prove that, and outside it a password change may come in between.
    ///
    /// # Errors
    /// `LoginFailed` if the record is another one by now, or gone.
    pub fn confirm(self, stored: Option<&[u8]>) -> Result<Confirmed, Refusal> {
        let same =
            stored.is_some_and(|record| Sha256::digest(record).ct_eq(&self.record_sha256).into());
        same.then_some(Confirmed {
            account: self.account,
            device: self.device,
        })
        .ok_or(Refusal::LoginFailed)
    }
}

/// A login whose record is still the stored one, so its device may get tokens. Only [`LoggedIn::confirm`]
/// makes one.
#[must_use]
pub struct Confirmed {
    account: AccountId,
    device: DeviceId,
}

impl Confirmed {
    #[must_use]
    pub fn account(&self) -> AccountId {
        self.account
    }

    #[must_use]
    pub fn device(&self) -> DeviceId {
        self.device
    }
}

/// The record to store after a password change. No `Debug`, on purpose.
#[must_use]
pub struct Record(Zeroizing<[u8; RECORD_LEN]>);

impl Record {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; RECORD_LEN] {
        &self.0
    }
}

struct Open {
    account: AccountId,
    since: u64,
    /// None if the start had no record, or a damaged one.
    record_sha256: Option<[u8; 32]>,
    state: LoginState,
}

#[derive(Default)]
struct Device {
    /// Login starts and password starts that were answered since the last successful login.
    starts: u32,
    last_start: u64,
    /// In a box, because a map moves its entries and leaves the old bytes behind, not wiped.
    open: Option<Box<Open>>,
}

impl Device {
    /// The rest of the wait: none after no start, then 1, 2, 4 … 512, 900, 900 s from the last one.
    fn wait(&self, now: u64) -> u64 {
        let Some(doublings) = self.starts.checked_sub(1) else {
            return 0;
        };
        let wait = 1_u64
            .checked_shl(doublings)
            .map_or(LONGEST_WAIT, |wait| wait.min(LONGEST_WAIT));
        wait.saturating_sub(now.saturating_sub(self.last_start))
    }

    /// The seconds until this entry goes.
    fn left(&self, now: u64) -> u64 {
        REST.saturating_sub(now.saturating_sub(self.last_start))
    }

    fn count(&mut self, now: u64) {
        self.starts = self.starts.saturating_add(1);
        self.last_start = now;
    }
}

/// The open logins, the waits and the budgets. No `Debug`, on purpose.
///
/// **A wait belongs to a device** and not to its account, so that a thief with one device who does not know the
/// password cannot make the member's other devices wait (the CTO's ruling of 2026-12-29). A login that succeeds
/// sets it back.
///
/// **A budget belongs to an account**, with a record or without: 22 starts of any kind and any device, and one more
/// each 450 s. Nothing but time gives one back, because whoever has taken over `vault-core` can cause everything
/// else (SCR-103). A thief with three devices, or with one and the password, can keep it empty.
///
/// One entry for each device with a start in the last 9,900 s, and one for each account whose budget is not full.
/// At a ceiling a device or an account without an entry is refused, and no entry goes early. In memory only, so a
/// restart ends every open login and every wait, and fills every budget.
pub struct Logins {
    open_seconds: u64,
    devices: BTreeMap<DeviceId, Device>,
    /// When the budget is full again. Each try that is missing is 450 s of the time until then.
    budgets: BTreeMap<AccountId, u64>,
}

impl Logins {
    /// An open login may be finished for `open_seconds`, the last second included.
    #[must_use]
    pub fn new(open_seconds: u64) -> Self {
        Self {
            open_seconds,
            devices: BTreeMap::new(),
            budgets: BTreeMap::new(),
        }
    }

    /// Answers KE1 with KE2 and opens a login, in place of an open one of this device.
    /// **The caller has already checked the device's proof**, and `account` is the one the device belongs to.
    ///
    /// `record` is what is stored, whatever its length. Without one, or with a damaged one, the client gets
    /// an answer like any other, and its login fails like one with a wrong password.
    ///
    /// # Errors
    /// `Wait`, `Full`, `Malformed` or `Internal`. None of them counts as a start or touches an open login.
    pub fn login_start(
        &mut self,
        setup: &ServerSetup,
        account: AccountId,
        device: DeviceId,
        record: Option<&[u8]>,
        ke1: &[u8; KE1_LEN],
        now: u64,
    ) -> Result<Started, Refusal> {
        let ((state, ke2), damaged_record) = self.evaluate(account, Some(device), now, |user| {
            let answered = match record.map(<&[u8; RECORD_LEN]>::try_from) {
                None => setup.login_start(user, None, ke1),
                Some(Ok(stored)) => setup.login_start(user, Some(stored), ke1),
                Some(Err(_)) => Err(opaque::Error::InvalidStoredData),
            };
            // A damaged record is refused before anything is evaluated, so this is one evaluation too.
            let damaged = matches!(answered, Err(opaque::Error::InvalidStoredData));
            let answered = if damaged {
                setup.login_start(user, None, ke1)
            } else {
                answered
            };
            Ok((answered?, damaged))
        })?;

        self.devices.entry(device).or_default().open = Some(Box::new(Open {
            account,
            since: now,
            record_sha256: record
                .filter(|_| !damaged_record)
                .map(|record| Sha256::digest(record).into()),
            state,
        }));
        Ok(Started {
            ke2,
            damaged_record,
        })
    }

    /// Checks KE3. The open login of this device is over, whatever the answer.
    /// **The caller has already checked the device's proof.**
    ///
    /// The count of starts stays as it is, after a good KE3 too: see [`Self::tokens_stored`].
    ///
    /// # Errors
    /// `LoginFailed` or `Internal`.
    pub fn login_finish(
        &mut self,
        device: DeviceId,
        ke3: &[u8; KE3_LEN],
        now: u64,
    ) -> Result<LoggedIn, Refusal> {
        self.forget_old(now);
        let open = self
            .devices
            .get_mut(&device)
            .and_then(|entry| entry.open.take())
            .ok_or(Refusal::LoginFailed)?;
        // The session key is dropped at once: nothing uses it. The state is wiped in its box.
        open.state.finish(ke3).map_err(|error| match error {
            opaque::Error::Internal => Refusal::Internal,
            _ => Refusal::LoginFailed,
        })?;
        Ok(LoggedIn {
            account: open.account,
            device,
            record_sha256: open.record_sha256.ok_or(Refusal::LoginFailed)?,
        })
    }

    /// The tokens of this login are on disk: the next start of its device does not wait for the last one. The
    /// budget of the account gets nothing back.
    // By value, so that one login sets the count back once.
    #[allow(clippy::needless_pass_by_value)]
    pub fn tokens_stored(&mut self, login: Confirmed) {
        if let Some(entry) = self.devices.get_mut(&login.device) {
            entry.starts = 0;
        }
    }

    /// Answers a registration request, the first half of a password change. It evaluates the password as a
    /// login start does, so it is a guess too: it waits and counts with them.
    /// **The caller has already checked the device's proof and its token**, and that the token is one from a
    /// login. `account` and `device` are those of the token.
    ///
    /// # Errors
    /// `Wait`, `Full`, `Malformed` or `Internal`. None of them counts as a start.
    pub fn password_start(
        &mut self,
        setup: &ServerSetup,
        account: AccountId,
        device: DeviceId,
        request: &[u8; REGISTRATION_REQUEST_LEN],
        now: u64,
    ) -> Result<[u8; REGISTRATION_RESPONSE_LEN], Refusal> {
        self.register(setup, account, Some(device), request, now)
    }

    /// Answers the first half of an enrolment or a recovery, for an account without a record too. No device asks, so
    /// the budget of the account is its one limit.
    ///
    /// # Errors
    /// As [`Self::password_start`].
    pub fn register_start(
        &mut self,
        setup: &ServerSetup,
        account: AccountId,
        request: &[u8; REGISTRATION_REQUEST_LEN],
        now: u64,
    ) -> Result<[u8; REGISTRATION_RESPONSE_LEN], Refusal> {
        self.register(setup, account, None, request, now)
    }

    fn register(
        &mut self,
        setup: &ServerSetup,
        account: AccountId,
        device: Option<DeviceId>,
        request: &[u8; REGISTRATION_REQUEST_LEN],
        now: u64,
    ) -> Result<[u8; REGISTRATION_RESPONSE_LEN], Refusal> {
        self.evaluate(account, device, now, |user| {
            setup.registration_start(user, request)
        })
    }

    /// Whether anything is kept for this device. If not, the caller can drop what it keeps for it too.
    #[must_use]
    pub fn remembers(&self, device: DeviceId) -> bool {
        self.devices.contains_key(&device)
    }

    /// Drops the open login and the count of a device that is gone. The budget of its account gets nothing back.
    /// **Only for a device that is revoked or removed**, once no start of it can come any more: for any other it would
    /// skip the wait.
    pub fn forget(&mut self, device: DeviceId) {
        self.devices.remove(&device);
    }

    /// **Every evaluation of the password function goes through here**, and this is the one place that counts them:
    /// `evaluate` calls [`opaque`] with the user id that it is given. An answer takes one try from the budget of the
    /// account, and counts for the device if one asks.
    fn evaluate<T>(
        &mut self,
        account: AccountId,
        device: Option<DeviceId>,
        now: u64,
        evaluate: impl FnOnce(&[u8]) -> Result<T, opaque::Error>,
    ) -> Result<T, Refusal> {
        self.forget_old(now);
        self.check(account, device, now)?;
        let answer = evaluate(&account.0).map_err(start_refusal)?;
        let full_at = self.budgets.entry(account).or_insert(now);
        *full_at = full_at.saturating_add(TRY_SECONDS);
        if let Some(device) = device {
            self.devices.entry(device).or_default().count(now);
        }
        Ok(answer)
    }

    /// Whether a start may be answered. Counts nothing.
    fn check(&self, account: AccountId, device: Option<DeviceId>, now: u64) -> Result<(), Refusal> {
        let (mut wait, mut full) = (0, 0);
        if let Some(device) = device {
            if let Some(entry) = self.devices.get(&device) {
                wait = entry.wait(now);
            } else if self.devices.len() >= MOST_DEVICES {
                full = next(self.devices.values().map(|entry| entry.left(now)));
            }
        }
        if let Some(full_at) = self.budgets.get(&account) {
            // The start would make it full one try later.
            let missing = full_at.saturating_sub(now).saturating_add(TRY_SECONDS);
            let empty = missing.saturating_sub(TRIES * TRY_SECONDS);
            wait = wait.max(empty.min(TRY_SECONDS));
        } else if self.budgets.len() >= MOST_BUDGETS {
            full = full.max(next(self.budgets.values().map(|at| at.saturating_sub(now))));
        }
        match (wait, full) {
            (0, 0) => Ok(()),
            (0, full) => Err(Refusal::Full(full)),
            (wait, full) => Err(Refusal::Wait(wait.max(full))),
        }
    }

    /// Ends the logins that are open for too long, and drops every entry whose time is over.
    fn forget_old(&mut self, now: u64) {
        self.budgets.retain(|_, full_at| *full_at > now);
        self.devices.retain(|_, entry| {
            entry
                .open
                .take_if(|open| now.saturating_sub(open.since) > self.open_seconds);
            entry.left(now) > 0
        });
    }
}

/// The seconds until the first of these entries goes, for an answer.
fn next(left: impl Iterator<Item = u64>) -> u64 {
    left.min().unwrap_or(0).min(LONGEST_WAIT)
}

fn start_refusal(error: opaque::Error) -> Refusal {
    match error {
        opaque::Error::InvalidMessage => Refusal::Malformed,
        _ => Refusal::Internal,
    }
}

/// Checks the upload, the second half of a password change, and gives the record to store in place of the
/// old one. It needs no start that anything remembers, and leaves the count of starts as it is.
/// **The caller has already checked the device's proof and its token**, and asks again in the transaction that
/// stores the record whether the token is alive and from a login.
///
/// # Errors
/// `Malformed` if the upload is.
pub fn password_finish(upload: &[u8; RECORD_LEN]) -> Result<Record, Refusal> {
    opaque::registration_finish(upload)
        .map(|record| Record(Zeroizing::new(record)))
        .map_err(start_refusal)
}
