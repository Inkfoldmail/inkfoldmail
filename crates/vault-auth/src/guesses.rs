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
//! **The budget of an account** (SCR-103) lies in [`Logins`] and needs none of this, because nothing sets it back.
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
    /// The number of the last finish of a device, while no start has counted after it. A login whose tokens were not
    /// stored leaves its own here, until [`Logins`] has nothing more of its device: so this is bounded as that is.
    storing: BTreeMap<DeviceId, u64>,
    finishes: u64,
}

impl Guesses {
    pub fn new(open_seconds: u64, setup: ServerSetup, clock: Clock) -> Self {
        Self {
            logins: Logins::new(open_seconds),
            setup,
            clock,
            storing: BTreeMap::new(),
            finishes: 0,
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
            .login_start(&self.setup, account, device, record, ke1, now);
        self.after_start(started, Some(device))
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
            .password_start(&self.setup, account, device, request, now);
        self.after_start(response, Some(device))
    }

    /// The first half of an enrolment or a recovery. It evaluates the password, so it is a guess.
    pub fn register_start(
        &mut self,
        account: AccountId,
        request: &[u8; REGISTRATION_REQUEST_LEN],
    ) -> Result<[u8; REGISTRATION_RESPONSE_LEN], Refusal> {
        let now = (self.clock)();
        let response = self
            .logins
            .register_start(&self.setup, account, request, now);
        self.after_start(response, None)
    }

    /// The number is for [`Self::tokens_stored`].
    pub fn login_finish(
        &mut self,
        device: DeviceId,
        ke3: &[u8; KE3_LEN],
    ) -> Result<(LoggedIn, u64), Refusal> {
        let now = (self.clock)();
        let login = self.logins.login_finish(device, ke3, now);
        self.forget_old();
        let login = login?;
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

    fn after_start<T>(
        &mut self,
        answer: Result<T, Refusal>,
        device: Option<DeviceId>,
    ) -> Result<T, Refusal> {
        self.forget_old();
        if let (Ok(_), Some(device)) = (&answer, device) {
            self.storing.remove(&device);
        }
        answer
    }

    fn forget_old(&mut self) {
        let logins = &self.logins;
        self.storing.retain(|device, _| logins.remembers(*device));
    }

    #[cfg(test)]
    pub fn is_storing(&self, device: DeviceId) -> bool {
        self.storing.contains_key(&device)
    }
}
