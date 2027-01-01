//! Callers without a device: a request signed with the key of an invite, of a device link or of a recovery identity
//! (`scr/070-invites-and-enrolment.md`, decision 5; INV-4).
//!
//! As for a request with a token there are two steps: [`JoiningGate::first_step`] before a byte of the body is read,
//! [`JoiningGate::second_step`] after its last one. Only the second gives a [`Joiner`]. It has the kind of its key in its
//! type, so a function that asks for one kind takes no other, and none is a [`Caller`](super::Caller).
//!
//! No log line, and no clock: the times are arguments. **Not reviewed by a cryptographer** (spec B6.9).

use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use inkfold_wire::AccountId;

use super::{Answer, Failure, Gate, Refusal, Refused, WITHOUT_TOKEN, refused_proof, with_nonce};
use crate::dpop::{self, CheckedWithoutToken, RequestWithoutToken, Standing, key_to_look_up};
use crate::proofs::AccountProofs;

/// Wrong tries of one address in an [`HOUR`] (spec B5.7; SCR-062, change 5).
const TRIES: usize = 30;
const HOUR: Duration = Duration::from_hours(1);
/// Addresses that are counted at the same time.
const ADDRESSES: usize = 1024;
/// What [`Refusal::Wait`] may say at most.
const LONGEST_WAIT: u64 = 900;

/// Where a key is looked up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Invites,
    OpenLinks,
    RecoveryKeys,
}

/// The kind of a key: [`Invite`], [`Link`] or [`Recovery`].
pub trait Kind: sealed::Kind + Send + Sync {}

mod sealed {
    pub trait Kind {
        const PLACE: super::Place;
        /// The calls that it opens, and no others.
        const PATHS: &'static [&'static str];
    }
}

pub struct Invite;
pub struct Link;
pub struct Recovery;

impl Kind for Invite {}
impl Kind for Link {}
impl Kind for Recovery {}

impl sealed::Kind for Invite {
    const PLACE: Place = Place::Invites;
    const PATHS: &'static [&'static str] = &["/enrol/password/start", "/enrol/account"];
}

impl sealed::Kind for Link {
    const PLACE: Place = Place::OpenLinks;
    const PATHS: &'static [&'static str] = &["/link/device", "/link/collect"];
}

impl sealed::Kind for Recovery {
    const PLACE: Place = Place::RecoveryKeys;
    const PATHS: &'static [&'static str] = &[
        "/enrol/activate",
        "/recovery/wrap",
        "/recovery/password/start",
        "/recovery/device",
    ];
}

/// A key as it is stored, and the one account that it belongs to.
pub struct Found {
    pub account: AccountId,
    pub key: [u8; 32],
}

/// The keys of invites (`system.db`), open links (memory) and recovery identities (`auth.db`).
///
/// **Do the same work for every key, also for one that is not there.** A failure or extra work that only a stored key
/// can cause tells a stranger that the key is stored. If a store fails it is a [`Failure`], never `None`: that would count
/// as a wrong try of an honest member.
pub trait Keys: Sync {
    /// Looks in this place only. `None` for a key that is not there, has run out at `now`, was withdrawn or is over;
    /// which one is not told. **A used invite that has not run out is found:** its caller answers for the state.
    fn find(
        &self,
        place: Place,
        key: &[u8; 32],
        now: u64,
    ) -> impl Future<Output = Result<Option<Found>, Failure>> + Send;
}

/// The head of a request.
#[derive(Clone, Copy)]
pub struct Head<'a> {
    /// `None` unless the request has exactly one field `DPoP`.
    pub proof: Option<&'a [u8]>,
    /// As received. The proof must be for it. Which one a path has is the router's to say.
    pub method: &'a str,
    /// The configured address of the listener, never from `Host`.
    pub base: &'a str,
    /// The path as received.
    pub path: &'a str,
    /// Who has sent it, as the connection says.
    pub address: IpAddr,
}

/// The first step has passed. **Not a [`Joiner`]:** the body is unread, and nothing may take effect.
#[must_use]
pub struct FirstStep<K> {
    checked: CheckedWithoutToken,
    account: AccountId,
    key: [u8; 32],
    proofs: Arc<AccountProofs>,
    kind: PhantomData<K>,
}

impl<K> FirstStep<K> {
    /// To charge the body to.
    #[must_use]
    pub fn account(&self) -> AccountId {
        self.account
    }
}

/// The holder of a stored key of this kind has signed this request, body included. **It says nothing of the state** of
/// the invite, the link or the account. Only [`JoiningGate::second_step`] makes one.
///
/// It is what the calls of its kind ask for:
///
/// ```
/// use inkfold_authsvc::gate::joining::{Invite, Joiner, Link, Recovery};
/// fn invite(joiner: Joiner<Invite>) -> Joiner<Invite> { joiner }
/// fn link(joiner: Joiner<Link>) -> Joiner<Link> { joiner }
/// fn recovery(joiner: Joiner<Recovery>) -> Joiner<Recovery> { joiner }
/// ```
///
/// None is a [`Caller`](super::Caller), or becomes one:
///
/// ```compile_fail,E0277
/// use inkfold_authsvc::gate::{Caller, joining::{Invite, Joiner}};
/// fn caller(joiner: Joiner<Invite>) -> Caller { joiner.into() }
/// ```
/// ```compile_fail,E0277
/// use inkfold_authsvc::gate::{Caller, joining::{Joiner, Link}};
/// fn caller(joiner: Joiner<Link>) -> Caller { joiner.into() }
/// ```
/// ```compile_fail,E0277
/// use inkfold_authsvc::gate::{Caller, joining::{Joiner, Recovery}};
/// fn caller(joiner: Joiner<Recovery>) -> Caller { joiner.into() }
/// ```
///
/// Nor does one kind stand for another, or one request for two:
///
/// ```compile_fail,E0308
/// use inkfold_authsvc::gate::joining::{Invite, Joiner, Recovery};
/// fn other(joiner: Joiner<Invite>) -> Joiner<Recovery> { joiner }
/// ```
/// ```compile_fail,E0277
/// use inkfold_authsvc::gate::joining::{Invite, Joiner};
/// fn twice<T: Clone>() {}
/// twice::<Joiner<Invite>>();
/// ```
#[must_use]
pub struct Joiner<K> {
    account: AccountId,
    key: [u8; 32],
    time: u64,
    kind: PhantomData<K>,
}

impl<K> Joiner<K> {
    /// The account of the key. The caller has not named it and cannot name another.
    #[must_use]
    pub fn account(&self) -> AccountId {
        self.account
    }

    /// The stored public key, by which the invite, the link or the recovery is found again.
    #[must_use]
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// The time with which the second step was judged, in seconds since 1970.
    #[must_use]
    pub fn time(&self) -> u64 {
        self.time
    }
}

/// One for the process, because it counts the wrong tries. The nonces and the used `jti`s are those of the [`Gate`]: the
/// nonces are the account's, and callers without a device have one cache of it, apart from the devices' (SCR-091).
pub struct JoiningGate<S> {
    keys: S,
    tries: WrongTries,
}

impl<S: Keys> JoiningGate<S> {
    #[must_use]
    pub fn new(keys: S) -> Self {
        Self {
            keys,
            tries: WrongTries::default(),
        }
    }

    /// Before a byte of the body is read. `now` is as in [`Gate`]. `at` is the same moment on a clock that never goes back,
    /// for the count of wrong tries.
    ///
    /// # Errors
    /// `BadProof`, the same for a key that is not there and for a wrong signature, and in its place `Wait` for an address
    /// with too many wrong tries. **What a stored key has signed is never refused for the count.** `FreshNonce`, or a
    /// failure. `OurFault` also for a path that is not one of this kind.
    pub async fn first_step<K: Kind, T, D>(
        &self,
        gate: &Gate<T, D>,
        head: &Head<'_>,
        now: u64,
        at: Instant,
    ) -> Result<Answer<FirstStep<K>>, Refused>
    where
        Gate<T, D>: Sync,
    {
        if !K::PATHS.contains(&head.path) {
            return Err(Refusal::OurFault.into());
        }
        let wrong = || Refused::from(self.tries.wrong(head.address, at));
        let proof = head.proof.ok_or_else(wrong)?;
        let named = key_to_look_up(proof, &mut { WITHOUT_TOKEN }).ok_or_else(wrong)?;
        let found = self.keys.find(K::PLACE, &named, now).await?;
        // Before anything is made for an account: a stranger can name any key.
        let Found { account, key } = found.ok_or_else(wrong)?;

        let proofs = gate.proofs.account(account);
        let request = RequestWithoutToken {
            method: head.method,
            url: &format!("{}{}", head.base, head.path),
        };
        let (checked, time) = proofs
            .check_without_token(
                None,
                proof,
                &mut { WITHOUT_TOKEN },
                Standing::Registered(key),
                &request,
                now,
            )
            .map_err(|error| {
                let refused = refused_proof(error, &proofs, now);
                if signed(error) {
                    return refused;
                }
                Refused {
                    why: self.tries.wrong(head.address, at),
                    ..refused
                }
            })?;
        let step = FirstStep {
            checked,
            account,
            key,
            proofs: Arc::clone(&proofs),
            kind: PhantomData,
        };
        Ok(Answer {
            value: step,
            nonce: proofs.nonce(time)?,
        })
    }

    /// After the last byte of the body, with the SHA-256 of all of it as it was sent. The key is looked up again.
    ///
    /// # Errors
    /// `BadProof`, also if the key has gone since the first step; or a failure. No try is counted: the key has signed.
    pub async fn second_step<K: Kind>(
        &self,
        step: FirstStep<K>,
        body_sha256: &[u8; 32],
        now: u64,
    ) -> Result<Answer<Joiner<K>>, Refused> {
        let time = step.proofs.time(now);
        let nonce = step.proofs.nonce(time)?;
        with_nonce(nonce, self.finish(step, body_sha256, time).await)
    }

    async fn finish<K: Kind>(
        &self,
        step: FirstStep<K>,
        body_sha256: &[u8; 32],
        time: u64,
    ) -> Result<Joiner<K>, Refusal> {
        let found = self.keys.find(K::PLACE, &step.key, time).await?;
        let Found { account, key } = found.ok_or(Refusal::BadProof)?;
        let _accepted = step
            .checked
            .finish(Standing::Registered(key), body_sha256)?;
        // A key belongs to one account for as long as it is stored.
        if account != step.account {
            return Err(Refusal::OurFault);
        }
        Ok(Joiner {
            account,
            key,
            time,
            kind: PhantomData,
        })
    }
}

/// Whether the signature was good when the proof was refused. No wildcard: a new refusal must be given its side here.
pub(super) fn signed(error: dpop::Error) -> bool {
    use dpop::Refusal as Proof;
    match error {
        dpop::Error::UnusableStoredKey => false,
        dpop::Error::Refused(refusal) => match refusal {
            Proof::RevokedDevice
            | Proof::UnknownDevice
            | Proof::CompactForm
            | Proof::HeaderJson
            | Proof::HeaderShape
            | Proof::Type
            | Proof::Algorithm
            | Proof::KeyForm
            | Proof::OtherKey
            | Proof::TokenKey
            | Proof::Signature => false,
            // Of the claims: `key_to_look_up` has read the header with the same budget.
            Proof::TooLarge
            | Proof::ClaimsJson
            | Proof::ClaimsShape
            | Proof::Method
            | Proof::Url
            | Proof::TokenHash
            | Proof::TooOld
            | Proof::TooFarAhead
            | Proof::Jti
            | Proof::FreshNonce
            | Proof::Replay
            | Proof::CacheFull
            | Proof::Body => true,
        },
    }
}

/// The requests of each address whose key is unknown or whose signature is wrong, and that are younger than an
/// [`HOUR`]. In memory only; an address is never logged.
#[derive(Default)]
struct WrongTries(Mutex<BTreeMap<IpAddr, Vec<Instant>>>);

impl WrongTries {
    /// Counts one, and says what it is answered with.
    fn wrong(&self, address: IpAddr, at: Instant) -> Refusal {
        let mut counted = self.alive(at);
        let source = peer_group(address);
        // `Wait` says that the try was wrong, as good ones pass. It does not say whether the key is stored.
        if counted.len() >= ADDRESSES && !counted.contains_key(&source) {
            return Refusal::Wait(LONGEST_WAIT);
        }
        let tries = counted.entry(source).or_default();
        if let Some(seconds) = seconds_left(tries, at) {
            return Refusal::Wait(seconds);
        }
        tries.push(at);
        Refusal::BadProof
    }

    fn alive(&self, at: Instant) -> MutexGuard<'_, BTreeMap<IpAddr, Vec<Instant>>> {
        // Nothing can panic between two changes, so the counts are whole even then.
        let mut counted = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        counted.retain(|_, tries| {
            tries.retain(|&tried| at.saturating_duration_since(tried) < HOUR);
            !tries.is_empty()
        });
        counted
    }
}

/// Until the oldest of the [`TRIES`] ends, or [`LONGEST_WAIT`] if that is sooner. Then the client asks again.
fn seconds_left(tries: &[Instant], at: Instant) -> Option<u64> {
    if tries.len() < TRIES {
        return None;
    }
    let left = HOUR.saturating_sub(at.saturating_duration_since(*tries.iter().min()?));
    Some(
        left.as_millis()
            .div_ceil(1000)
            .try_into()
            .map_or(LONGEST_WAIT, |seconds: u64| seconds.clamp(1, LONGEST_WAIT)),
    )
}

/// What counts as one address: an IPv4 address, also in its IPv6 form, or an IPv6 /64 (SCR-082, 1.5).
#[must_use]
pub fn peer_group(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => {
            let network = address.to_bits() >> 64 << 64;
            IpAddr::V6(Ipv6Addr::from_bits(network))
        }
        address @ IpAddr::V4(_) => address,
    }
}
