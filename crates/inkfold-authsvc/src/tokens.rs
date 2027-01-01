//! What happens to the access and refresh tokens of one device at a login, a refresh, a first use, a logout
//! and a password change, and when a refresh is the reuse of spec B5.7 (`scr/060-http-binding.md`,
//! decision 5).
//!
//! [`Tokens`] is the state of one device. Each event takes it and gives a [`Step`]: the new state, what
//! happened to the *spent* tokens, and the answer. The caller reads the state, calls the event and stores the
//! step in one transaction, before the request has any other effect. [`Step::store`] gives the answer after that.
//!
//! Four words for a refresh token. The *newest* is the last one made. The *replaced* one was sent to make the
//! newest pair, and is kept until that pair is used, because the answer may have been lost. A *spent* one
//! was replaced by a pair that has been used. An *ended* one is forgotten, as if it was never made.
//!
//! No clock, no I/O, no log line. **Not reviewed by a cryptographer** (spec B6.9).

use inkfold_wire::{AccountId, DeviceId};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;

/// The numbers of the rules. There is no default.
#[derive(Clone, Copy)]
pub struct Rules {
    /// The life of an access token.
    pub access_seconds: u64,
    /// The life of a refresh token, from its own making.
    pub refresh_seconds: u64,
    /// For how long, the last second included, a *spent* token may still be a late copy of an honest
    /// request. Not less than the 120 s that a proof can be under way (SCR-045), or honest devices are revoked.
    pub late_seconds: u64,
    /// How many live access tokens stop a refresh.
    pub max_access: usize,
}

/// The SHA-256 of a token's text as it is sent, so for an access token also the hash that `ath` covers.
/// No `==`: hashes are compared in constant time, in here.
#[derive(Clone, Copy)]
pub struct TokenHash(pub [u8; 32]);

impl TokenHash {
    #[must_use]
    pub fn of(token: &str) -> Self {
        Self(Sha256::digest(token).into())
    }

    fn is(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

/// Whether an access token came from a login. Only such a one may change the password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Login,
    Refresh,
}

#[derive(Clone)]
pub struct AccessToken {
    pub sha256: TokenHash,
    /// The thumbprint of the device key at the time of issue.
    pub jkt: String,
    /// The first second in which it is refused.
    pub end: u64,
    /// The refresh token that was made with it.
    pub pair: TokenHash,
    pub origin: Origin,
}

#[derive(Clone, Copy)]
pub struct RefreshToken {
    pub sha256: TokenHash,
    /// The first second in which it is refused.
    pub end: u64,
}

/// A *spent* refresh token. The caller keeps these, because there can be thousands, and may drop one at its
/// `end`.
#[derive(Clone, Copy)]
pub struct SpentToken {
    pub sha256: TokenHash,
    pub end: u64,
    /// When it became spent.
    pub since: u64,
}

/// What the caller does with its *spent* tokens of this device.
#[must_use]
pub enum SpentChange {
    Keep,
    Add(SpentToken),
    ForgetAll,
}

/// The tokens that are given out: the only place with their text.
pub struct Pair {
    pub access_token: Zeroizing<String>,
    pub refresh_token: Zeroizing<String>,
    pub expires_in: u64,
}

/// What an event gives. The answer comes out only through [`Step::store`].
///
/// ```compile_fail,E0616
/// # use inkfold_authsvc::tokens::{Pair, Step};
/// fn careless(step: Step<Pair>) -> Pair {
///     step.answer
/// }
/// ```
#[must_use]
pub struct Step<T> {
    tokens: Tokens,
    spent: SpentChange,
    answer: T,
}

impl<T> Step<T> {
    /// Gives the new state and the change of the *spent* tokens to `store`, which writes both and commits.
    ///
    /// # Errors
    /// That of `store`. The answer is dropped then, because nobody may act on it.
    pub fn store<E>(
        self,
        store: impl FnOnce(Tokens, SpentChange) -> Result<(), E>,
    ) -> Result<T, E> {
        store(self.tokens, self.spent)?;
        Ok(self.answer)
    }
}

/// What a refresh token is worth at this moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Judgment {
    /// Never made, ended or expired: *invalid token*, before the proof is looked at.
    Unknown,
    /// Perhaps a late copy of an honest request: *invalid token*, after the proof.
    LateCopy,
    /// The device must be revoked, after the proof and whatever the state of the account is.
    Reused,
    Live,
}

/// The answer to a refresh.
#[must_use]
pub enum Refreshed {
    Pair(Pair),
    InvalidToken,
    /// A verdict and not a deed: the caller revokes the device.
    Reused,
    /// As many access tokens are alive as may be. One of them ends in `wait` seconds.
    TooOften {
        wait: u64,
    },
}

/// The access token has ended, or was never made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidToken;

/// The system gives no randomness. Nothing was made, so the stored state stays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoRandomness;

/// The state of one device.
#[derive(Clone)]
pub struct Tokens {
    pub account: AccountId,
    pub device: DeviceId,
    pub newest: Option<RefreshToken>,
    /// If there is one, the newest pair has not been used yet.
    pub replaced: Option<RefreshToken>,
    /// The caller may leave out those that have expired.
    pub access: Vec<AccessToken>,
}

impl Tokens {
    /// A device that has never logged in.
    #[must_use]
    pub fn new(account: AccountId, device: DeviceId) -> Self {
        Self {
            account,
            device,
            newest: None,
            replaced: None,
            access: Vec::new(),
        }
    }

    /// The access token with this hash, if it is alive. Changes nothing, so it is no use of the token.
    #[must_use]
    pub fn access(&self, hash: &TokenHash, now: u64) -> Option<&AccessToken> {
        self.access
            .iter()
            .find(|token| token.sha256.is(hash) && now < token.end)
    }

    /// What a refresh with this token would meet. Changes nothing. `spent` is the caller's record of this
    /// hash, if it has one for this device.
    pub fn judge(
        &self,
        hash: &TokenHash,
        spent: Option<&SpentToken>,
        now: u64,
        rules: &Rules,
    ) -> Judgment {
        let mut live = self.newest.iter().chain(&self.replaced);
        if live.any(|token| token.sha256.is(hash) && now < token.end) {
            return Judgment::Live;
        }
        match spent.filter(|token| token.sha256.is(hash) && now < token.end) {
            None => Judgment::Unknown,
            // A clock that was set back gives 0.
            Some(token) if now.saturating_sub(token.since) <= rules.late_seconds => {
                Judgment::LateCopy
            }
            Some(_) => Judgment::Reused,
        }
    }

    /// A login has succeeded with the device key of `jkt`. Everything older ends.
    ///
    /// # Errors
    /// [`NoRandomness`].
    pub fn login(self, jkt: &str, now: u64, rules: &Rules) -> Result<Step<Pair>, NoRandomness> {
        let mut tokens = Self::new(self.account, self.device);
        let answer = tokens.add_pair(Origin::Login, jkt, now, rules)?;
        Ok(Step {
            tokens,
            spent: SpentChange::ForgetAll,
            answer,
        })
    }

    /// A refresh whose proof holds with the device key of `jkt`, for an active account. `spent` is as for
    /// [`Tokens::judge`], read in the same transaction as the state.
    ///
    /// # Errors
    /// [`NoRandomness`].
    pub fn refresh(
        mut self,
        hash: &TokenHash,
        spent: Option<&SpentToken>,
        jkt: &str,
        now: u64,
        rules: &Rules,
    ) -> Result<Step<Refreshed>, NoRandomness> {
        match self.judge(hash, spent, now, rules) {
            Judgment::Unknown | Judgment::LateCopy => {
                return Ok(self.unchanged(Refreshed::InvalidToken));
            }
            Judgment::Reused => return Ok(self.unchanged(Refreshed::Reused)),
            Judgment::Live => {}
        }

        // The caller may have dropped an expired newest token, so ask for the replaced one itself.
        let again = self
            .replaced
            .is_some_and(|replaced| replaced.sha256.is(hash));
        // Sending the replaced token says that the newest pair never arrived, so that pair ends.
        let lost = self.newest.filter(|_| again);
        let stays = |token: &AccessToken| {
            now < token.end && !lost.is_some_and(|lost| token.pair.is(&lost.sha256))
        };
        let ends = self.access.iter().filter(|token| stays(token));
        let ends: Vec<u64> = ends.map(|token| token.end).collect();
        let too_often = ends.len() >= rules.max_access;
        if !too_often {
            self.access.retain(stays);
        }

        // The newest token is used by being sent, also when no new pair is made.
        let spent = if again {
            SpentChange::Keep
        } else {
            self.spend_replaced(now)
        };
        let answer = if too_often {
            // The longest wait is one life, also after the clock was set back.
            let wait = ends.into_iter().min().map(|end| end - now);
            let wait = wait.map_or(rules.access_seconds, |wait| wait.min(rules.access_seconds));
            Refreshed::TooOften { wait }
        } else {
            if !again {
                self.replaced = self.newest;
            }
            Refreshed::Pair(self.add_pair(Origin::Refresh, jkt, now, rules)?)
        };
        Ok(Step {
            tokens: self,
            spent,
            answer,
        })
    }

    /// A request with this access token has passed both steps of its proof, for an active account.
    pub fn use_access(mut self, hash: &TokenHash, now: u64) -> Step<Result<(), InvalidToken>> {
        let Some(token) = self.access(hash, now) else {
            return self.unchanged(Err(InvalidToken));
        };
        let pair = token.pair;
        let spent = if self.newest.is_some_and(|newest| newest.sha256.is(&pair)) {
            self.spend_replaced(now)
        } else {
            SpentChange::Keep
        };
        Step {
            tokens: self,
            spent,
            answer: Ok(()),
        }
    }

    /// A logout with this access token. One that a login has overtaken changes nothing. Every live token ends. The
    /// *spent* ones stay until their own end or the next login, so a reuse is still seen (SCR-091).
    pub fn logout(self, hash: &TokenHash, now: u64) -> Step<Result<(), InvalidToken>> {
        let (account, device) = (self.account, self.device);
        // A logout is a use of its token: it spends the replaced one itself, and does not rest on an earlier use.
        let mut step = self.use_access(hash, now);
        if step.answer.is_ok() {
            step.tokens = Self::new(account, device);
        }
        step
    }

    /// The password of the account was changed. For every device of the account, the one that did it too.
    #[must_use]
    pub fn password_changed(mut self) -> Self {
        for token in &mut self.access {
            token.origin = Origin::Refresh;
        }
        self
    }

    fn unchanged<T>(self, answer: T) -> Step<T> {
        Step {
            tokens: self,
            spent: SpentChange::Keep,
            answer,
        }
    }

    /// The newest pair is used, so its owner has it, and the token before it is needed no more.
    fn spend_replaced(&mut self, now: u64) -> SpentChange {
        let Some(token) = self.replaced.take() else {
            return SpentChange::Keep;
        };
        // After a clock was set back the older token can have the later end. A device that slept until the
        // newer one expired would then send the older one and be revoked.
        let end = self
            .newest
            .map_or(token.end, |newest| newest.end.min(token.end));
        SpentChange::Add(SpentToken {
            sha256: token.sha256,
            end,
            since: now,
        })
    }

    fn add_pair(
        &mut self,
        origin: Origin,
        jkt: &str,
        now: u64,
        rules: &Rules,
    ) -> Result<Pair, NoRandomness> {
        let access_token = new_token(&mut OsRng)?;
        let refresh_token = new_token(&mut OsRng)?;
        let newest = RefreshToken {
            sha256: TokenHash::of(&refresh_token),
            end: now.saturating_add(rules.refresh_seconds),
        };
        self.newest = Some(newest);
        self.access.push(AccessToken {
            sha256: TokenHash::of(&access_token),
            jkt: jkt.to_owned(),
            end: now.saturating_add(rules.access_seconds),
            pair: newest.sha256,
            origin,
        });
        Ok(Pair {
            access_token,
            refresh_token,
            expires_in: rules.access_seconds,
        })
    }
}

/// 32 random bytes in unpadded base64url.
fn new_token(source: &mut impl RngCore) -> Result<Zeroizing<String>, NoRandomness> {
    let mut bytes = Zeroizing::new([0; 32]);
    source
        .try_fill_bytes(&mut *bytes)
        .map_err(|_| NoRandomness)?;
    Ok(base64url(&bytes))
}

/// The encoder of `inkfold-wire` is not for secrets: it leaves copies behind.
fn base64url(bytes: &[u8; 32]) -> Zeroizing<String> {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    // Room for all of it at once: a string that grows leaves its old buffer behind.
    let mut text = Zeroizing::new(String::with_capacity(44));
    for three in bytes.chunks(3) {
        // The last chunk has two bytes, and 0 for the third.
        let at = |place: usize| three.get(place).copied().unwrap_or(0);
        let bits = u32::from_be_bytes([0, at(0), at(1), at(2)]);
        for shift in [18, 12, 6, 0] {
            let [.., low] = (bits >> shift).to_be_bytes();
            text.push(char::from(LETTERS[usize::from(low % 64)]));
        }
    }
    // The letter that stands for the byte that is not there.
    text.truncate(43);
    text
}
