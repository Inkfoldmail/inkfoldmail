//! The rules around [`opaque`](crate::opaque) (`scr/060-http-binding.md`, decision 5): which logins are open,
//! how a missing or damaged record is hidden from the client, how a password is changed, and how long a device
//! must wait before it may guess again.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The device must wait this many seconds, 1 to 900.
    Wait(u64),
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
    fn check_wait(&self, now: u64) -> Result<(), Refusal> {
        let Some(doublings) = self.starts.checked_sub(1) else {
            return Ok(());
        };
        let wait = 1_u64
            .checked_shl(doublings)
            .map_or(LONGEST_WAIT, |wait| wait.min(LONGEST_WAIT));
        match wait.saturating_sub(now.saturating_sub(self.last_start)) {
            0 => Ok(()),
            left => Err(Refusal::Wait(left)),
        }
    }

    fn count(&mut self, now: u64) {
        self.starts = self.starts.saturating_add(1);
        self.last_start = now;
    }
}

/// The open logins and the waits. A wait belongs to a device and not to its account, so that a thief with one
/// device cannot make the member's other devices wait (the CTO's ruling of 2026-12-29). One entry for each
/// device that has started, until [`Self::forget`]. In memory only, so a restart ends every open login and
/// every wait. No `Debug`, on purpose.
pub struct Logins {
    open_seconds: u64,
    devices: BTreeMap<DeviceId, Device>,
}

impl Logins {
    /// An open login may be finished for `open_seconds`, the last second included.
    #[must_use]
    pub fn new(open_seconds: u64) -> Self {
        Self {
            open_seconds,
            devices: BTreeMap::new(),
        }
    }

    /// Answers KE1 with KE2 and opens a login, in place of an open one of this device.
    /// **The caller has already checked the device's proof**, and `account` is the one the device belongs to.
    ///
    /// `record` is what is stored, whatever its length. Without one, or with a damaged one, the client gets
    /// an answer like any other, and its login fails like one with a wrong password.
    ///
    /// # Errors
    /// `Wait`, `Malformed` or `Internal`. None of them counts as a start or touches an open login.
    pub fn login_start(
        &mut self,
        setup: &ServerSetup,
        account: AccountId,
        device: DeviceId,
        record: Option<&[u8]>,
        ke1: &[u8; KE1_LEN],
        now: u64,
    ) -> Result<Started, Refusal> {
        self.before_start(device, now)?;
        let user = &account.0;
        let stored = record.map(<&[u8; RECORD_LEN]>::try_from);
        let answered = match stored {
            None => setup.login_start(user, None, ke1),
            Some(Ok(stored)) => setup.login_start(user, Some(stored), ke1),
            Some(Err(_)) => Err(opaque::Error::InvalidStoredData),
        };
        let damaged_record = matches!(answered, Err(opaque::Error::InvalidStoredData));
        let (state, ke2) = if damaged_record {
            setup.login_start(user, None, ke1)
        } else {
            answered
        }
        .map_err(start_refusal)?;

        let entry = self.devices.entry(device).or_default();
        entry.count(now);
        entry.open = Some(Box::new(Open {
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
        self.end_old_logins(now);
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

    /// The tokens of this login are on disk: the next start of its device is free.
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
    /// `Wait`, `Malformed` or `Internal`. None of them counts as a start.
    pub fn password_start(
        &mut self,
        setup: &ServerSetup,
        account: AccountId,
        device: DeviceId,
        request: &[u8; REGISTRATION_REQUEST_LEN],
        now: u64,
    ) -> Result<[u8; REGISTRATION_RESPONSE_LEN], Refusal> {
        self.before_start(device, now)?;
        let response = setup
            .registration_start(&account.0, request)
            .map_err(start_refusal)?;
        self.devices.entry(device).or_default().count(now);
        Ok(response)
    }

    /// Drops the open login and the count of a device that is gone. **Only for a device that is revoked or
    /// removed**, once no start of it can come any more: for any other it would skip the wait.
    pub fn forget(&mut self, device: DeviceId) {
        self.devices.remove(&device);
    }

    fn before_start(&mut self, device: DeviceId, now: u64) -> Result<(), Refusal> {
        self.end_old_logins(now);
        self.devices
            .get(&device)
            .map_or(Ok(()), |entry| entry.check_wait(now))
    }

    fn end_old_logins(&mut self, now: u64) {
        for entry in self.devices.values_mut() {
            entry
                .open
                .take_if(|open| now.saturating_sub(open.since) > self.open_seconds);
        }
    }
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
