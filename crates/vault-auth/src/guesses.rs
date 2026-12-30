//! [`Logins`] with what it needs at each call, the login secret and a monotonic clock, and with the one thing that it
//! cannot see: a guess that comes while the tokens of a login are being stored.
//!
//! **The gap.** Whoever holds the lock on a [`Guesses`] must not wait for the disk, so a login takes the lock twice: for
//! [`Guesses::login_finish`], and for [`Guesses::tokens_stored`] once its tokens are on disk. In between the same device
//! can start again. That start is a guess and is counted, and [`Logins::tokens_stored`] would set the count to 0 with
//! that guess in it: a guess for nothing at every login.
//!
//! **Why it is closed.** A finish that succeeds leaves a number for its device in `storing`, and every start that
//! counts takes the number away. All of it happens under the one lock, so a login finds its own number again if and
//! only if no start has counted since its finish, and only then is the count set back. A later finish of the device has
//! another number, because numbers are never used twice, so a login cannot act for another one. A login that finds no
//! number gives its tokens all the same and leaves the count as it is: a wait gets longer by this, never shorter.
//!
//! **The start of a first or a recovered record** has a wait of its own for each account, with the same steps (SCR-070,
//! decision 11). It lies in a second [`Logins`], so no login ever waits for it. An enrolment and a recovery set it back,
//! and the same gap is closed the same way: only if no such start has counted since before the write.
//!
//! **Not reviewed by a cryptographer** (spec B6.9).

use std::collections::BTreeMap;

use inkfold_authsvc::login::{Confirmed, LoggedIn, Logins, Refusal, Started};
use inkfold_authsvc::opaque::{
    KE1_LEN, KE3_LEN, REGISTRATION_REQUEST_LEN, REGISTRATION_RESPONSE_LEN, ServerSetup,
};
use inkfold_wire::{AccountId, DeviceId};

/// The seconds of a monotonic clock. It is asked while the lock is held, or a wait could begin before an earlier one.
pub type Clock = Box<dyn Fn() -> u64 + Send>;

/// The open logins and the waits. No `Debug`, on purpose.
pub struct Guesses {
    logins: Logins,
    setup: ServerSetup,
    clock: Clock,
    /// The number of the last finish of a device, while no start has counted after it. One entry for each device at
    /// the most: a login whose tokens were not stored leaves its own here, and nobody asks for that number again.
    storing: BTreeMap<DeviceId, u64>,
    finishes: u64,
    /// The waits of [`Self::register_start`], under the id of the account. No device and no open login is in here.
    registers: Logins,
    /// The number of the last such start of an account, until its wait is set back. Numbers are never used twice.
    last_registers: BTreeMap<AccountId, u64>,
    register_starts: u64,
}

impl Guesses {
    pub fn new(open_seconds: u64, setup: ServerSetup, clock: Clock) -> Self {
        Self {
            logins: Logins::new(open_seconds),
            setup,
            clock,
            storing: BTreeMap::new(),
            finishes: 0,
            registers: Logins::new(open_seconds),
            last_registers: BTreeMap::new(),
            register_starts: 0,
        }
    }

    pub fn login_start(
        &mut self,
        account: AccountId,
        device: DeviceId,
        record: Option<&[u8]>,
        ke1: &[u8; KE1_LEN],
    ) -> Result<Started, Refusal> {
        let now = (self.clock)();
        let started = self
            .logins
            .login_start(&self.setup, account, device, record, ke1, now)?;
        self.storing.remove(&device);
        Ok(started)
    }

    pub fn password_start(
        &mut self,
        account: AccountId,
        device: DeviceId,
        request: &[u8; REGISTRATION_REQUEST_LEN],
    ) -> Result<[u8; REGISTRATION_RESPONSE_LEN], Refusal> {
        let now = (self.clock)();
        let response = self
            .logins
            .password_start(&self.setup, account, device, request, now)?;
        self.storing.remove(&device);
        Ok(response)
    }

    /// The first half of an enrolment or a recovery. It evaluates the password, so it is a guess.
    pub fn register_start(
        &mut self,
        account: AccountId,
        request: &[u8; REGISTRATION_REQUEST_LEN],
    ) -> Result<[u8; REGISTRATION_RESPONSE_LEN], Refusal> {
        let now = (self.clock)();
        let waits_as = DeviceId(account.0);
        let response =
            self.registers
                .password_start(&self.setup, account, waits_as, request, now)?;
        self.register_starts += 1;
        self.last_registers.insert(account, self.register_starts);
        Ok(response)
    }

    /// For [`Self::registered`]. Ask before the record is written.
    pub fn last_register_start(&self, account: AccountId) -> Option<u64> {
        self.last_registers.get(&account).copied()
    }

    /// A new record of this account is on disk. Its next start is free, unless one has counted since `last`.
    pub fn registered(&mut self, account: AccountId, last: Option<u64>) {
        if self.last_register_start(account) == last {
            self.last_registers.remove(&account);
            self.registers.forget(DeviceId(account.0));
        }
    }

    /// The number is for [`Self::tokens_stored`].
    pub fn login_finish(
        &mut self,
        device: DeviceId,
        ke3: &[u8; KE3_LEN],
    ) -> Result<(LoggedIn, u64), Refusal> {
        let now = (self.clock)();
        let login = self.logins.login_finish(device, ke3, now)?;
        self.finishes += 1;
        self.storing.insert(device, self.finishes);
        Ok((login, self.finishes))
    }

    /// The tokens of the login with this number are on disk. Its device may start again without a wait, unless it has
    /// started again already.
    pub fn tokens_stored(&mut self, login: Confirmed, number: u64) {
        if self.storing.get(&login.device()) == Some(&number) {
            self.storing.remove(&login.device());
            self.logins.tokens_stored(login);
        }
    }

    #[cfg(test)]
    pub fn is_storing(&self, device: DeviceId) -> bool {
        self.storing.contains_key(&device)
    }
}
