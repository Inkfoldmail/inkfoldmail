//! The nonces of each account and the [`ReplayCache`]s of its devices, kept together (SCR-045, "What the caller
//! must do"; SCR-062, change 4; SCR-091).
//!
//! After a restart the caches are empty, and only the nonces stop a proof from before it. So they live only in
//! memory and end together, and no call here takes a nonce from the caller. A device's cache is made at its first
//! proof, which is safe because nothing was forgotten: it has used none since those nonces were made. Callers
//! without a device have one cache of the account.
//!
//! No clock, no I/O, no log line. **Not reviewed by a cryptographer** (spec B6.9).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use inkfold_wire::{AccountId, Budget, DeviceId};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::dpop::{
    self, Checked, CheckedWithoutToken, Error, Freshness, Limits, ReplayCache, Request,
    RequestWithoutToken, Standing,
};

#[cfg(test)]
mod tests;

/// The same for every account, for the life of a [`Proofs`].
#[derive(Clone, Copy)]
pub struct Settings {
    /// How many entries one [`ReplayCache`] holds: that of a device, or that of the account's callers without one.
    pub max_entries: usize,
    pub limits: Limits,
    /// A nonce older than this is replaced when the next one is asked for. One older than four of these
    /// periods is refused (the CTO's ruling of 2026-12-29).
    pub nonce_seconds: u64,
}

/// The system gives no randomness, so there is no new nonce. The nonces stay as they were.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoRandomness;

impl fmt::Display for NoRandomness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the system gives no randomness")
    }
}

impl std::error::Error for NoRandomness {}

/// 16 random bytes in unpadded base64url. No `Debug` (INV-7).
#[derive(Clone)]
pub struct Nonce(Zeroizing<String>);

impl Nonce {
    fn new(source: &mut impl RngCore) -> Result<Self, NoRandomness> {
        const LETTERS: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut bytes = Zeroizing::new([0; 16]);
        source
            .try_fill_bytes(&mut *bytes)
            .map_err(|_| NoRandomness)?;
        let bits = Zeroizing::new(u128::from_be_bytes(*bytes));
        // Room for all of it at once: a string that grows leaves its old buffer behind.
        let mut text = Zeroizing::new(String::with_capacity(22));
        // 21 letters of 6 bits. The last letter has the 2 bits that are left and 4 zeros.
        for shift in (2..128).step_by(6).rev() {
            let [.., low] = (*bits >> shift).to_be_bytes();
            text.push(char::from(LETTERS[usize::from(low % 64)]));
        }
        let [.., low] = (*bits << 4).to_be_bytes();
        text.push(char::from(LETTERS[usize::from(low % 64)]));
        Ok(Self(text))
    }

    /// For the field `DPoP-Nonce`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The proof state of every account. One for the process: a second one has other
/// nonces, so it answers `FreshNonce` to a proof made for the first.
pub struct Proofs {
    settings: Settings,
    accounts: Mutex<BTreeMap<AccountId, Arc<AccountProofs>>>,
}

impl Proofs {
    #[must_use]
    pub fn new(settings: Settings) -> Self {
        Self {
            settings,
            accounts: Mutex::default(),
        }
    }

    /// The state of this account, made at its first request. **It is never dropped**, so ask only for the
    /// account of a device that the store knows: any other id would stay here for good.
    #[must_use]
    pub fn account(&self, id: AccountId) -> Arc<AccountProofs> {
        let mut accounts = self.map();
        let account = accounts
            .entry(id)
            .or_insert_with(|| Arc::new(AccountProofs::new(self.settings)));
        Arc::clone(account)
    }

    /// Drops the cache of this device. It makes no account state, and leaves the cache of the callers without a
    /// device.
    ///
    /// **Call it only when no proof of the device can pass the checks before the `jti` any more**: the device was
    /// revoked, or was a web session that ended and whose id is never used again, and **after that is stored**. A
    /// request that asked the standing just before can make a cache again after the drop (SCR-091, part 2).
    pub fn forget_device(&self, id: DeviceId) {
        // The map is let go before an account is locked: a busy one must not hold up the others.
        let accounts: Vec<_> = self.map().values().cloned().collect();
        for account in accounts {
            account.lock().devices.remove(&id);
        }
    }

    /// How many accounts have a state.
    #[cfg(test)]
    pub(crate) fn states(&self) -> usize {
        self.map().len()
    }

    /// Held only to look an account up, never while a proof is checked.
    fn map(&self) -> MutexGuard<'_, BTreeMap<AccountId, Arc<AccountProofs>>> {
        self.accounts.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The nonces, the [`ReplayCache`]s and the latest time of one account. Every call locks it by itself, for that
/// one call, and raises the latest time, also when it refuses.
pub struct AccountProofs(Mutex<State>);

struct State {
    settings: Settings,
    /// Only a registered device gets one.
    devices: BTreeMap<DeviceId, ReplayCache>,
    /// That of the callers without a device. Never dropped.
    joiners: Option<ReplayCache>,
    latest: u64,
    /// With the time when it was made.
    present: Option<(u64, Nonce)>,
    /// The one before it, valid until the next change at the latest.
    before: Option<(u64, Nonce)>,
}

impl AccountProofs {
    fn new(settings: Settings) -> Self {
        Self(Mutex::new(State {
            settings,
            devices: BTreeMap::new(),
            joiners: None,
            latest: 0,
            present: None,
            before: None,
        }))
    }

    /// A panic elsewhere must not lock the member out. A state left half-way refuses more, never less.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The later of the time given and the latest one that any call here was given.
    #[must_use]
    pub fn time(&self, now: u64) -> u64 {
        self.lock().advance(now)
    }

    /// The present nonce, or a new one if that is older than [`Settings::nonce_seconds`]. The one before the
    /// present one stays valid; the one before that ends. None is valid for longer than four periods.
    ///
    /// # Errors
    /// [`NoRandomness`], only when a new one is needed.
    pub fn nonce(&self, now: u64) -> Result<Nonce, NoRandomness> {
        self.lock().nonce(now, &mut OsRng)
    }

    /// Which devices have a cache, and whether the callers without a device have one.
    #[cfg(test)]
    pub(crate) fn cached(&self) -> (Vec<DeviceId>, bool) {
        let state = self.lock();
        (
            state.devices.keys().copied().collect(),
            state.joiners.is_some(),
        )
    }

    /// [`dpop::check`] with this account's nonces and the cache of the device `id`. Also gives the time with which the proof was
    /// judged, as [`AccountProofs::time`] has it.
    ///
    /// # Errors
    /// Those of [`dpop::check`].
    pub fn check(
        &self,
        id: DeviceId,
        proof: &[u8],
        budget: &mut Budget,
        device: Standing,
        request: &Request<'_>,
        now: u64,
    ) -> Result<(Checked, u64), Error> {
        self.lock()
            .judge(Some(id), device, now, |freshness, cache| {
                dpop::check(proof, budget, device, request, freshness, cache)
            })
    }

    /// [`AccountProofs::check`] for a call that has no access token: [`dpop::check_without_token`]. `None` is a
    /// caller without a device (the key of an invite, a link or a recovery identity).
    ///
    /// # Errors
    /// Those of [`dpop::check_without_token`].
    pub fn check_without_token(
        &self,
        id: Option<DeviceId>,
        proof: &[u8],
        budget: &mut Budget,
        device: Standing,
        request: &RequestWithoutToken<'_>,
        now: u64,
    ) -> Result<(CheckedWithoutToken, u64), Error> {
        self.lock().judge(id, device, now, |freshness, cache| {
            dpop::check_without_token(proof, budget, device, request, freshness, cache)
        })
    }
}

impl State {
    fn advance(&mut self, now: u64) -> u64 {
        self.latest = self.latest.max(now);
        self.latest
    }

    fn nonce(&mut self, now: u64, source: &mut impl RngCore) -> Result<Nonce, NoRandomness> {
        let now = self.advance(now);
        if let Some((made, nonce)) = &self.present
            && now.saturating_sub(*made) <= self.settings.nonce_seconds
        {
            return Ok(nonce.clone());
        }
        let new = Nonce::new(source)?;
        self.before = self.present.replace((now, new.clone()));
        Ok(new)
    }

    fn judge<T>(
        &mut self,
        id: Option<DeviceId>,
        device: Standing,
        now: u64,
        check: impl FnOnce(&Freshness<'_>, &mut ReplayCache) -> Result<T, Error>,
    ) -> Result<(T, u64), Error> {
        let now = self.advance(now);
        let greatest_age = self.settings.nonce_seconds.saturating_mul(4);
        let nonces: Vec<_> = [&self.present, &self.before]
            .into_iter()
            .flatten()
            .filter(|(made, _)| now.saturating_sub(*made) <= greatest_age)
            .map(|(_, nonce)| nonce.as_str())
            .collect();
        let freshness = Freshness {
            now,
            nonces: &nonces,
        };
        let settings = self.settings;
        let new = || ReplayCache::new(settings.max_entries, settings.limits);
        // `dpop` refuses any other standing before it stores a `jti`, so its cache is thrown away.
        let mut thrown_away;
        let cache = match (device, id) {
            (Standing::Registered(_), Some(id)) => self.devices.entry(id).or_insert_with(new),
            (Standing::Registered(_), None) => self.joiners.get_or_insert_with(new),
            _ => {
                thrown_away = new();
                &mut thrown_away
            }
        };
        check(&freshness, cache).map(|checked| (checked, now))
    }
}
