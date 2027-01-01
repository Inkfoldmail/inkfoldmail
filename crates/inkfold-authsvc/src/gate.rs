//! The one order in which a request is let in (`scr/060-http-binding.md`, decisions 3 to 5; INV-4), over the
//! proofs, the nonces and what is stored of tokens and devices.
//!
//! A request with an access token goes through [`Gate::token`], [`Gate::first_step`] and, after the last byte of
//! its body, [`Gate::second_step`]. Only the last one gives a [`Caller`], and nothing of the request may take
//! effect before. After a wait for memory [`Gate::still_allowed`] asks once more. Refresh and login have no
//! access token and are one call each.
//!
//! **Every `now` is the clock**, in seconds since 1970, read just before the call. The gate finds out itself
//! which time the tokens are judged with (`scr/064-vault-auth-socket.md`, "`now`").
//!
//! No clock, no I/O, no log line. **Not reviewed by a cryptographer** (spec B6.9).

use std::sync::Arc;

use inkfold_wire::{AccountId, Budget, DeviceId};

use crate::dpop::{self, Checked, Request, RequestWithoutToken, Standing};
use crate::opaque::{
    KE1_LEN, KE2_LEN, KE3_LEN, RECORD_LEN, REGISTRATION_REQUEST_LEN, REGISTRATION_RESPONSE_LEN,
};
use crate::proofs::{AccountProofs, NoRandomness, Nonce, Proofs, Settings};
use crate::tokens::{InvalidToken, Judgment, Origin, Pair, Refreshed, TokenHash};

pub mod joining;
#[cfg(test)]
mod tests;

/// For one proof with an access token (SCR-045, "The budget").
const WITH_TOKEN: Budget = Budget {
    bytes: 4096,
    items: 13,
    depth: 2,
};

/// For one without: there is no `ath` (SCR-060, decision 5).
const WITHOUT_TOKEN: Budget = Budget {
    items: 12,
    ..WITH_TOKEN
};

/// A token's text: 32 bytes in unpadded base64url.
const TOKEN_LEN: usize = 43;

/// A store gave no answer. Nobody is let in then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// No question was asked, so nothing has changed.
    Away,
    /// A question was asked and no good answer came. It is not known whether something has changed.
    OurFault,
}

/// What is stored of an access token that is alive.
pub struct Access {
    pub account: AccountId,
    pub device: DeviceId,
    /// The thumbprint of the device key at the time of issue.
    pub jkt: String,
    /// The first second in which the token is refused.
    pub end: u64,
    pub origin: Origin,
    /// Whether [`Tokens::use_access`] would change something.
    pub first_use: bool,
}

/// Why an open login gives no tokens: there is none, it is too old, KE3 is wrong, or **the stored record is not
/// the one that its start used**. The client must not learn which.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoginFailed;

/// Why a login start is not answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginStartRefusal {
    UnknownDevice,
    Malformed,
    /// The device must wait this many seconds, 1 to 900.
    Wait(u64),
}

/// Why half of a password change is not done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordRefusal {
    InvalidToken,
    /// The access token is not from a login, or no longer counts as one.
    NotFromLogin,
    Malformed,
    /// As in [`LoginStartRefusal`]. A finish never waits.
    Wait(u64),
}

/// The tokens and the open logins, as `vault-auth` answers for them (SCR-064, decision 3). `account` says whose
/// question it is, for the limit of two at a time (decision 4); it is not sent.
///
/// **[`use_access`](Self::use_access), [`refresh`](Self::refresh), [`log_out`](Self::log_out),
/// [`login_finish`](Self::login_finish) and [`password_finish`](Self::password_finish) are one transaction each,
/// which judges the stored state again and is on disk before the answer.** What a find said before gives no right.
pub trait Tokens: Sync {
    /// `None` for every token that is no access token, has ended or has expired. Changes nothing. An [`Access`]
    /// does not say which token it is about, so an answer to another question must never come out here.
    fn find_access(
        &self,
        token: &TokenHash,
        now: u64,
    ) -> impl Future<Output = Result<Option<Access>, Failure>> + Send;

    /// `Unknown` for another device's token too. Changes nothing.
    fn find_refresh(
        &self,
        device: DeviceId,
        token: &TokenHash,
        now: u64,
    ) -> impl Future<Output = Result<Judgment, Failure>> + Send;

    /// [`tokens::Tokens::use_access`](crate::tokens::Tokens::use_access).
    fn use_access(
        &self,
        account: AccountId,
        token: &TokenHash,
        now: u64,
    ) -> impl Future<Output = Result<Result<(), InvalidToken>, Failure>> + Send;

    /// [`tokens::Tokens::refresh`](crate::tokens::Tokens::refresh). It does not revoke. The gate also asks this for
    /// a token that is no longer live, whatever the state of the account is: that changes nothing and never
    /// gives a pair.
    fn refresh(
        &self,
        account: AccountId,
        device: DeviceId,
        token: &TokenHash,
        now: u64,
    ) -> impl Future<Output = Result<Refreshed, Failure>> + Send;

    /// [`tokens::Tokens::logout`](crate::tokens::Tokens::logout).
    fn log_out(
        &self,
        account: AccountId,
        token: &TokenHash,
        now: u64,
    ) -> impl Future<Output = Result<Result<(), InvalidToken>, Failure>> + Send;

    /// A damaged record is not told: `vault-auth` counts it. There is no `now`, because `vault-auth` measures
    /// waits with a clock of its own.
    fn login_start(
        &self,
        account: AccountId,
        device: DeviceId,
        ke1: &[u8; KE1_LEN],
    ) -> impl Future<Output = Result<Result<[u8; KE2_LEN], LoginStartRefusal>, Failure>> + Send;

    /// The only call that gives tokens for a login. **The transaction that stores them first reads the
    /// account's record and compares it with the one that the start used**
    /// ([`LoggedIn::confirm`](crate::login::LoggedIn::confirm)); with another one, or none, it is
    /// [`LoginFailed`]. Without that a login with the old password survives a password change.
    fn login_finish(
        &self,
        account: AccountId,
        device: DeviceId,
        ke3: &[u8; KE3_LEN],
        now: u64,
    ) -> impl Future<Output = Result<Result<Pair, LoginFailed>, Failure>> + Send;

    /// Counts and waits like a login start of the token's device.
    fn password_start(
        &self,
        account: AccountId,
        token: &TokenHash,
        request: &[u8; REGISTRATION_REQUEST_LEN],
        now: u64,
    ) -> impl Future<
        Output = Result<Result<[u8; REGISTRATION_RESPONSE_LEN], PasswordRefusal>, Failure>,
    > + Send;

    /// The transaction that stores the record first asks whether the token is still alive and still from a
    /// login: another device's change may have come before.
    fn password_finish(
        &self,
        account: AccountId,
        token: &TokenHash,
        upload: &[u8; RECORD_LEN],
        now: u64,
    ) -> impl Future<Output = Result<Result<(), PasswordRefusal>, Failure>> + Send;
}

/// `account.role` of `system.db`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Member,
    Admin,
    Owner,
}

/// `account.state` of `system.db`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountState {
    Invited,
    Active,
    Suspended,
    Offboarding,
    Deleted,
}

/// A registered device and its account, as they are now.
pub struct Device {
    pub account: AccountId,
    /// Its Ed25519 public key.
    pub key: [u8; 32],
    pub revoked: bool,
    pub state: AccountState,
    pub role: Role,
}

/// The devices. The gate asks for every request and again at its second step, and keeps no answer. Neither may
/// whoever implements this.
///
/// A [`Device`] comes from two stores: its key and account from `vault-auth`, and its account, its standing and
/// the account's state and role from `system.db`. So:
///
/// - **Compare the two accounts. If they differ, it is [`Failure::OurFault`].** With an access token the gate
///   compares the token's account too, but at a refresh or a login it has nothing to compare with.
/// - **Ask both stores for every id, also for one that the first does not know.** Otherwise a failure that only a
///   known device can cause, or the time, tells a stranger at a login that the device exists.
/// - **A revoked device is `Some` with `revoked: true`**, never `None`.
pub trait Devices: Sync {
    /// `None` for a device that nobody knows.
    fn device(&self, id: DeviceId) -> impl Future<Output = Result<Option<Device>, Failure>> + Send;
}

/// Why a request is not let in, or its call is not done. One for each answer that a client can get.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    InvalidToken,
    BadProof,
    /// The client must send the request again with the nonce of this answer.
    FreshNonce,
    Revoked,
    /// A *spent* refresh token was sent again. **The caller of the gate revokes the device that the refresh
    /// named, and answers *revoked* only when that is stored.** If it cannot be stored, the answer is our fault:
    /// the token stays *spent*, so the next try is refused in the same way.
    Reused,
    Suspended,
    /// The account is neither active nor suspended.
    Forbidden,
    PasswordLoginNeeded,
    LoginFailed,
    /// The OPAQUE message is malformed.
    Malformed,
    /// Seconds until the client may try again, at most 900.
    Wait(u64),
    /// See [`Failure::Away`].
    Away,
    /// See [`Failure::OurFault`].
    OurFault,
}

impl From<Failure> for Refusal {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Away => Self::Away,
            Failure::OurFault => Self::OurFault,
        }
    }
}

impl From<InvalidToken> for Refusal {
    fn from(_: InvalidToken) -> Self {
        Self::InvalidToken
    }
}

impl From<LoginFailed> for Refusal {
    fn from(_: LoginFailed) -> Self {
        Self::LoginFailed
    }
}

impl From<LoginStartRefusal> for Refusal {
    fn from(refusal: LoginStartRefusal) -> Self {
        match refusal {
            LoginStartRefusal::UnknownDevice => Self::BadProof,
            LoginStartRefusal::Malformed => Self::Malformed,
            LoginStartRefusal::Wait(seconds) => Self::Wait(seconds),
        }
    }
}

impl From<PasswordRefusal> for Refusal {
    fn from(refusal: PasswordRefusal) -> Self {
        match refusal {
            PasswordRefusal::InvalidToken => Self::InvalidToken,
            PasswordRefusal::NotFromLogin => Self::PasswordLoginNeeded,
            PasswordRefusal::Malformed => Self::Malformed,
            PasswordRefusal::Wait(seconds) => Self::Wait(seconds),
        }
    }
}

/// The classes of SCR-060, decision 3, "The proof". No wildcard: a new refusal must be given its class here.
impl From<dpop::Refusal> for Refusal {
    fn from(refusal: dpop::Refusal) -> Self {
        use dpop::Refusal as Proof;
        match refusal {
            Proof::RevokedDevice => Self::Revoked,
            Proof::FreshNonce | Proof::CacheFull => Self::FreshNonce,
            Proof::UnknownDevice
            | Proof::TooLarge
            | Proof::CompactForm
            | Proof::HeaderJson
            | Proof::HeaderShape
            | Proof::Type
            | Proof::Algorithm
            | Proof::KeyForm
            | Proof::OtherKey
            | Proof::TokenKey
            | Proof::Signature
            | Proof::ClaimsJson
            | Proof::ClaimsShape
            | Proof::Method
            | Proof::Url
            | Proof::TokenHash
            | Proof::TooOld
            | Proof::TooFarAhead
            | Proof::Jti
            | Proof::Replay
            | Proof::Body => Self::BadProof,
        }
    }
}

/// A refusal, and what goes with it.
#[must_use]
pub struct Refused {
    pub why: Refusal,
    /// For the field `DPoP-Nonce`: there exactly when the answer must have one.
    pub nonce: Option<Nonce>,
    /// The stored key of the device is unusable. For the caller to count. **The client must not learn it**: at a
    /// login it hears the same as for an unknown device.
    pub damaged_key: bool,
}

impl<T: Into<Refusal>> From<T> for Refused {
    fn from(why: T) -> Self {
        Self {
            why: why.into(),
            nonce: None,
            damaged_key: false,
        }
    }
}

impl From<NoRandomness> for Refusal {
    fn from(_: NoRandomness) -> Self {
        Self::OurFault
    }
}

/// A call that was done.
#[must_use]
pub struct Answer<T> {
    pub value: T,
    /// For the field `DPoP-Nonce`.
    pub nonce: Nonce,
}

/// The first step of the proof has passed, so every answer from here on has a nonce.
fn with_nonce<T>(nonce: Nonce, result: Result<T, Refusal>) -> Result<Answer<T>, Refused> {
    match result {
        Ok(value) => Ok(Answer { value, nonce }),
        Err(why) => Err(Refused {
            nonce: Some(nonce),
            ..why.into()
        }),
    }
}

/// An access token that was alive when it was looked up. It says nothing of who has sent it.
#[must_use]
pub struct Token {
    sha256: TokenHash,
    found: Access,
}

impl Token {
    /// The first second in which the token is refused.
    #[must_use]
    pub fn ends(&self) -> u64 {
        self.found.end
    }
}

/// What a request with an access token is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Any,
    /// A new password: the token must be from a login.
    NewPassword,
}

/// The first step has passed. **Not a [`Caller`]:** the body is unread, and nothing may take effect.
///
/// ```compile_fail,E0277
/// # use inkfold_authsvc::gate::FirstStep;
/// fn twice<T: Clone>() {}
/// twice::<FirstStep>();
/// ```
#[must_use]
pub struct FirstStep {
    checked: Checked,
    token: TokenHash,
    account: AccountId,
    purpose: Purpose,
    proofs: Arc<AccountProofs>,
}

impl FirstStep {
    /// For the comparison with the account in a path, and to charge the body to.
    #[must_use]
    pub fn account(&self) -> AccountId {
        self.account
    }
}

/// A registered device of an active account has signed this request, body included, and holds a token that was
/// alive at its last byte. Only [`Gate::second_step`] and [`Gate::still_allowed`] make one.
///
/// ```compile_fail,E0277
/// # use inkfold_authsvc::gate::Caller;
/// fn twice<T: Clone>() {}
/// twice::<Caller>();
/// ```
#[must_use]
pub struct Caller {
    account: AccountId,
    device: DeviceId,
    role: Role,
    origin: Origin,
    token: TokenHash,
    /// The time of the second step.
    time: u64,
    /// [`Token::ends`] of the token, as it was stored at the step that made this.
    ends: u64,
    /// The device's public key, as the step that made this had it.
    key: [u8; 32],
    proofs: Arc<AccountProofs>,
}

impl Caller {
    #[must_use]
    pub fn account(&self) -> AccountId {
        self.account
    }

    #[must_use]
    pub fn device(&self) -> DeviceId {
        self.device
    }

    #[must_use]
    pub fn role(&self) -> Role {
        self.role
    }

    #[must_use]
    pub fn origin(&self) -> Origin {
        self.origin
    }

    /// The first second in which the token of this request is refused.
    #[must_use]
    pub fn ends(&self) -> u64 {
        self.ends
    }

    /// The key that `vault-auth` names for the device. After [`Gate::second_step`] the proof has held under it.
    #[must_use]
    pub fn key(&self) -> [u8; 32] {
        self.key
    }
}

/// The proof of a call without an access token, and what it must be for.
#[derive(Clone, Copy)]
pub struct Signed<'a> {
    /// `None` unless the request has exactly one field `DPoP`.
    pub proof: Option<&'a [u8]>,
    pub method: &'a str,
    /// From the configured address of the listener and the path as received, never from `Host`.
    pub url: &'a str,
    /// The SHA-256 of the body as it was sent.
    pub body_sha256: [u8; 32],
}

/// Both steps of a proof without a token have passed.
struct Proven {
    account: AccountId,
    state: AccountState,
    /// The time with which the proof was judged.
    time: u64,
    nonce: Nonce,
}

/// One for the process, because it holds the nonces and the used `jti`s of every account.
pub struct Gate<T, D> {
    tokens: T,
    devices: D,
    proofs: Proofs,
}

impl<T: Tokens, D: Devices> Gate<T, D> {
    #[must_use]
    pub fn new(tokens: T, devices: D, settings: Settings) -> Self {
        Self {
            tokens,
            devices,
            proofs: Proofs::new(settings),
        }
    }

    /// [`Proofs::forget_device`], which says when it may be called.
    pub fn forget_device(&self, id: DeviceId) {
        self.proofs.forget_device(id);
    }

    /// Row 6: the token of the field `Authorization`.
    ///
    /// # Errors
    /// `InvalidToken`, or a failure.
    pub async fn token(&self, text: &str, now: u64) -> Result<Token, Refused> {
        let sha256 = hash(text)?;
        let found = self.tokens.find_access(&sha256, now).await?;
        let found = found.ok_or(InvalidToken)?;
        Ok(Token { sha256, found })
    }

    /// Rows 8 and 9, before a byte of the body is read. `url` is as in [`Signed`].
    ///
    /// # Errors
    /// `Revoked`, `FreshNonce`, `BadProof`, `InvalidToken`, `Suspended`, `Forbidden`, `PasswordLoginNeeded`, or a
    /// failure.
    pub async fn first_step(
        &self,
        token: Token,
        proof: &[u8],
        method: &str,
        url: &str,
        purpose: Purpose,
        now: u64,
    ) -> Result<Answer<FirstStep>, Refused> {
        let Token { sha256, found } = token;
        let device = self.device_of(&found).await?;
        // Before anything is made for the account.
        let device = device.ok_or(Refusal::BadProof)?;
        let proofs = self.proofs.account(found.account);
        let request = Request {
            method,
            url,
            token_sha256: sha256.0,
            token_jkt: &found.jkt,
        };
        let standing = standing(Some(&device));
        let (checked, time) = proofs
            .check(
                found.device,
                proof,
                &mut { WITH_TOKEN },
                standing,
                &request,
                now,
            )
            .map_err(|error| refused_proof(error, &proofs, now))?;
        let nonce = proofs.nonce(time)?;
        let allowed = if time >= found.end {
            Err(Refusal::InvalidToken)
        } else {
            allowed(device.state, found.origin, purpose)
        };
        let step = allowed.map(|()| FirstStep {
            checked,
            token: sha256,
            account: found.account,
            purpose,
            proofs,
        });
        with_nonce(nonce, step)
    }

    /// Row 14, after the last byte of the body, with the SHA-256 of all of it as it was sent. If this is the
    /// first use of the token's pair, that is stored.
    ///
    /// # Errors
    /// `InvalidToken`, `Revoked`, `BadProof`, `Suspended`, `Forbidden`, `PasswordLoginNeeded`, or a failure.
    pub async fn second_step(
        &self,
        step: FirstStep,
        body_sha256: &[u8; 32],
        now: u64,
    ) -> Result<Answer<Caller>, Refused> {
        let time = step.proofs.time(now);
        let nonce = step.proofs.nonce(time)?;
        with_nonce(nonce, self.row_14(step, body_sha256, time).await)
    }

    async fn row_14(
        &self,
        step: FirstStep,
        body_sha256: &[u8; 32],
        time: u64,
    ) -> Result<Caller, Refusal> {
        let (found, device) = self.look_again(&step.token, time).await?;
        let signed = step.checked.finish(standing(device.as_ref()), body_sha256);
        let _accepted = signed.map_err(Refusal::from)?;
        // The proof holds for every device with this public key, and another account may have one.
        if found.account != step.account {
            return Err(Refusal::OurFault);
        }
        let device = in_order(device)?;
        allowed(device.state, found.origin, step.purpose)?;
        if found.first_use {
            let used = self.tokens.use_access(found.account, &step.token, time);
            used.await??;
        }
        Ok(caller(&found, &device, step.token, time, step.proofs))
    }

    /// Row 15a, after a wait: the token, the device and the account once more. No proof is checked and no use is
    /// stored. The [`Caller`] that comes back has what is stored now.
    ///
    /// # Errors
    /// `InvalidToken`, `Revoked`, `BadProof`, `Suspended`, `Forbidden`, or a failure. The caller is gone then.
    pub async fn still_allowed(&self, before: Caller, now: u64) -> Result<Answer<Caller>, Refused> {
        let time = before.proofs.time(now);
        let nonce = before.proofs.nonce(time)?;
        with_nonce(nonce, self.row_15a(before, time).await)
    }

    async fn row_15a(&self, before: Caller, time: u64) -> Result<Caller, Refusal> {
        let (found, device) = self.look_again(&before.token, time).await?;
        // No proof is checked here, so nothing else would notice the record of another token.
        if (found.account, found.device) != (before.account, before.device) {
            return Err(Refusal::OurFault);
        }
        let device = in_order(device)?;
        allowed(device.state, found.origin, Purpose::Any)?;
        Ok(caller(&found, &device, before.token, time, before.proofs))
    }

    /// Ends every live token of the device. The *spent* ones stay (SCR-091).
    ///
    /// # Errors
    /// `InvalidToken`, or a failure.
    pub async fn log_out(&self, caller: Caller) -> Result<Answer<()>, Refused> {
        let nonce = caller.proofs.nonce(caller.time)?;
        let done = self
            .tokens
            .log_out(caller.account, &caller.token, caller.time);
        let done = done.await;
        with_nonce(nonce, flat(done))
    }

    /// The first half of a password change. The caller's first step had [`Purpose::NewPassword`].
    ///
    /// # Errors
    /// `InvalidToken`, `PasswordLoginNeeded`, `Malformed`, `Wait`, or a failure.
    pub async fn password_start(
        &self,
        caller: Caller,
        request: &[u8; REGISTRATION_REQUEST_LEN],
    ) -> Result<Answer<[u8; REGISTRATION_RESPONSE_LEN]>, Refused> {
        let nonce = caller.proofs.nonce(caller.time)?;
        let work = async {
            from_login(caller.origin)?;
            let Caller {
                account,
                token,
                time,
                ..
            } = &caller;
            let start = self.tokens.password_start(*account, token, request, *time);
            flat(start.await)
        };
        with_nonce(nonce, work.await)
    }

    /// The second half. It needs no start that anything remembers.
    ///
    /// # Errors
    /// `InvalidToken`, `PasswordLoginNeeded`, `Malformed`, or a failure.
    pub async fn password_finish(
        &self,
        caller: Caller,
        upload: &[u8; RECORD_LEN],
    ) -> Result<Answer<()>, Refused> {
        let nonce = caller.proofs.nonce(caller.time)?;
        let work = async {
            from_login(caller.origin)?;
            let Caller {
                account,
                token,
                time,
                ..
            } = &caller;
            let finish = self.tokens.password_finish(*account, token, upload, *time);
            flat(finish.await)
        };
        with_nonce(nonce, work.await)
    }

    /// `token` and `device` are those of the body.
    ///
    /// # Errors
    /// `InvalidToken`, `BadProof`, `Revoked`, `FreshNonce`, `Reused`, `Suspended`, `Forbidden`, `Wait`, or a
    /// failure.
    pub async fn refresh(
        &self,
        device: DeviceId,
        token: &str,
        signed: &Signed<'_>,
        now: u64,
    ) -> Result<Answer<Pair>, Refused> {
        let token = hash(token)?;
        let found = self.tokens.find_refresh(device, &token, now).await?;
        if found == Judgment::Unknown {
            return Err(Refusal::InvalidToken.into());
        }
        let Proven {
            account,
            state,
            time,
            nonce,
        } = self.prove(device, signed, now).await?;
        let work = async {
            // Reuse comes before the state of the account: a suspension must not hide it. What was found with
            // the clock says only that the token is *spent*. The refresh judges it with the time of the proof,
            // and gives no pair for it.
            if found == Judgment::Live {
                active(state)?;
            }
            match self.tokens.refresh(account, device, &token, time).await? {
                Refreshed::Pair(pair) => Ok(pair),
                Refreshed::InvalidToken => Err(Refusal::InvalidToken),
                Refreshed::Reused => Err(Refusal::Reused),
                Refreshed::TooOften { wait } => Err(Refusal::Wait(wait)),
            }
        };
        with_nonce(nonce, work.await)
    }

    /// `device` and `ke1` are those of the body.
    ///
    /// # Errors
    /// `BadProof`, `FreshNonce`, `Suspended`, `Forbidden`, `Malformed`, `Wait`, or a failure.
    pub async fn login_start(
        &self,
        device: DeviceId,
        ke1: &[u8; KE1_LEN],
        signed: &Signed<'_>,
        now: u64,
    ) -> Result<Answer<[u8; KE2_LEN]>, Refused> {
        let proven = self.prove(device, signed, now).await.map_err(hidden)?;
        let work = async {
            active(proven.state)?;
            flat(self.tokens.login_start(proven.account, device, ke1).await)
        };
        with_nonce(proven.nonce, work.await)
    }

    /// `device` and `ke3` are those of the body.
    ///
    /// # Errors
    /// `BadProof`, `FreshNonce`, `Suspended`, `Forbidden`, `LoginFailed`, or a failure.
    pub async fn login_finish(
        &self,
        device: DeviceId,
        ke3: &[u8; KE3_LEN],
        signed: &Signed<'_>,
        now: u64,
    ) -> Result<Answer<Pair>, Refused> {
        let proven = self.prove(device, signed, now).await.map_err(hidden)?;
        let work = async {
            active(proven.state)?;
            let finish = self
                .tokens
                .login_finish(proven.account, device, ke3, proven.time);
            flat(finish.await)
        };
        with_nonce(proven.nonce, work.await)
    }

    /// Both steps of a proof without a token.
    async fn prove(&self, id: DeviceId, signed: &Signed<'_>, now: u64) -> Result<Proven, Refused> {
        let proof = signed.proof.ok_or(Refusal::BadProof)?;
        let device = self.devices.device(id).await?;
        // Before anything is made for an account: a stranger can name any device.
        let device = device.ok_or(Refusal::BadProof)?;
        let proofs = self.proofs.account(device.account);
        let request = RequestWithoutToken {
            method: signed.method,
            url: signed.url,
        };
        let standing = standing(Some(&device));
        let (checked, time) = proofs
            .check_without_token(
                Some(id),
                proof,
                &mut { WITHOUT_TOKEN },
                standing,
                &request,
                now,
            )
            .map_err(|error| refused_proof(error, &proofs, now))?;
        let nonce = proofs.nonce(time)?;
        let accepted = checked.finish(standing, &signed.body_sha256);
        let Answer { nonce, .. } = with_nonce(nonce, accepted.map_err(Refusal::from))?;
        Ok(Proven {
            account: device.account,
            state: device.state,
            time,
            nonce,
        })
    }

    async fn look_again(
        &self,
        token: &TokenHash,
        time: u64,
    ) -> Result<(Access, Option<Device>), Refusal> {
        let found = self.tokens.find_access(token, time).await?;
        let found = found.filter(|found| time < found.end);
        let found = found.ok_or(Refusal::InvalidToken)?;
        let device = self.device_of(&found).await?;
        Ok((found, device))
    }

    /// The device of a token. The two stores must name one account, or the role and the state would be another
    /// member's.
    async fn device_of(&self, found: &Access) -> Result<Option<Device>, Refusal> {
        let device = self.devices.device(found.device).await?;
        match device {
            Some(device) if device.account != found.account => Err(Refusal::OurFault),
            device => Ok(device),
        }
    }
}

/// The hash to ask for. A text of another length is no token, so nothing is asked.
fn hash(token: &str) -> Result<TokenHash, InvalidToken> {
    (token.len() == TOKEN_LEN)
        .then(|| TokenHash::of(token))
        .ok_or(InvalidToken)
}

fn standing(device: Option<&Device>) -> Standing {
    match device {
        None => Standing::Unknown,
        Some(device) if device.revoked => Standing::Revoked,
        Some(device) => Standing::Registered(device.key),
    }
}

/// The refusals of [`standing`] where no proof is checked.
fn in_order(device: Option<Device>) -> Result<Device, Refusal> {
    match device {
        None => Err(Refusal::BadProof),
        Some(device) if device.revoked => Err(Refusal::Revoked),
        Some(device) => Ok(device),
    }
}

fn active(state: AccountState) -> Result<(), Refusal> {
    match state {
        AccountState::Active => Ok(()),
        AccountState::Suspended => Err(Refusal::Suspended),
        AccountState::Invited | AccountState::Offboarding | AccountState::Deleted => {
            Err(Refusal::Forbidden)
        }
    }
}

/// Row 9.
fn allowed(state: AccountState, origin: Origin, purpose: Purpose) -> Result<(), Refusal> {
    active(state)?;
    match purpose {
        Purpose::Any => Ok(()),
        Purpose::NewPassword => from_login(origin),
    }
}

fn from_login(origin: Origin) -> Result<(), Refusal> {
    match origin {
        Origin::Login => Ok(()),
        Origin::Refresh => Err(Refusal::PasswordLoginNeeded),
    }
}

fn caller(
    found: &Access,
    device: &Device,
    token: TokenHash,
    time: u64,
    proofs: Arc<AccountProofs>,
) -> Caller {
    Caller {
        account: found.account,
        device: found.device,
        role: device.role,
        origin: found.origin,
        token,
        time,
        ends: found.end,
        key: device.key,
        proofs,
    }
}

/// A refusal of step 1. Only a client that must take a new nonce gets one.
fn refused_proof(error: dpop::Error, proofs: &AccountProofs, now: u64) -> Refused {
    match error {
        dpop::Error::UnusableStoredKey => Refused {
            damaged_key: true,
            ..Refusal::OurFault.into()
        },
        dpop::Error::Refused(refusal) => match refusal.into() {
            Refusal::FreshNonce => match proofs.nonce(now) {
                Ok(nonce) => Refused {
                    nonce: Some(nonce),
                    ..Refusal::FreshNonce.into()
                },
                Err(error) => error.into(),
            },
            why => why.into(),
        },
    }
}

/// At a login the sender has shown nothing that says the device exists. So a revoked device and one with a
/// damaged key are answered as an unknown one and a wrong signature are (SCR-060, decision 5).
fn hidden(refused: Refused) -> Refused {
    if refused.damaged_key || refused.why == Refusal::Revoked {
        return Refused {
            why: Refusal::BadProof,
            ..refused
        };
    }
    refused
}

fn flat<T, E: Into<Refusal>>(result: Result<Result<T, E>, Failure>) -> Result<T, Refusal> {
    result?.map_err(Into::into)
}
