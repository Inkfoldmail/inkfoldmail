//! The check of a `DPoP` proof (RFC 9449) with the profile of SCR-045: did this device sign exactly this
//! request, now, and for the first time?
//!
//! A request with an access token goes through [`check`]. Login and refresh have none and go through
//! [`check_without_token`]. No proof passes both: the first wants the claim `ath` and the second refuses it.
//!
//! Two steps, because the proof covers a body that may be large. For a request with a token, [`check`] runs
//! before a byte of the body is read. [`Checked::finish`] runs before the request has any effect. Only the
//! second gives an [`Accepted`].
//!
//! No clock, no I/O, no log line. **Not reviewed by a cryptographer** (spec B6.9).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use ed25519_dalek::{Signature, VerifyingKey};
use inkfold_wire::{Budget, Error as JsonError, read};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
mod tests;

/// How long an entry of the [`ReplayCache`] counts, the last second included (spec B5.7).
const ENTRY_SECONDS: u64 = 120;

/// Why a proof is refused: the lines of the table in SCR-045, in its order. The caller must tell apart
/// `RevokedDevice`, a fresh nonce wanted (`FreshNonce` and `CacheFull`), and all others. The finer names are
/// for tests and counters. None carries text of the proof, the request or a nonce (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    RevokedDevice,
    UnknownDevice,
    /// The budget ran out.
    TooLarge,
    CompactForm,
    HeaderJson,
    HeaderShape,
    Type,
    Algorithm,
    /// The members of `jwk` are not those of a public Ed25519 key.
    KeyForm,
    /// The key in the header is not the registered one.
    OtherKey,
    /// The token is bound to another key.
    TokenKey,
    Signature,
    ClaimsJson,
    ClaimsShape,
    Method,
    Url,
    TokenHash,
    TooOld,
    TooFarAhead,
    Jti,
    FreshNonce,
    Replay,
    /// No room for an entry until the oldest one ends, at most 120 s from now.
    CacheFull,
    Body,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DPoP proof refused: {self:?}")
    }
}

impl std::error::Error for Refusal {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Refused(Refusal),
    /// The registered key is no point or a weak one. Our own store is wrong, so the client must not be told
    /// that its proof was.
    UnusableStoredKey,
}

impl From<Refusal> for Error {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => refusal.fmt(f),
            Self::UnusableStoredKey => f.write_str("the stored device key cannot be used"),
        }
    }
}

impl std::error::Error for Error {}

/// What the caller's store says of the device that the token names, or the body where there is no token.
/// Looked up for every request, and again for step 2; never taken from the token.
#[derive(Clone, Copy)]
pub enum Standing {
    /// With its Ed25519 public key.
    Registered([u8; 32]),
    Revoked,
    Unknown,
}

/// The request that the proof must be for. The caller has already checked the access token itself.
pub struct Request<'a> {
    pub method: &'a str,
    /// From the configured address of the listener and the path as received, never from `Host`.
    pub url: &'a str,
    /// The SHA-256 of the access token, as it stands in the `Authorization` field after the scheme.
    pub token_sha256: [u8; 32],
    /// The token's `cnf.jkt`.
    pub token_jkt: &'a str,
}

/// The request of a call that has no access token: login and refresh (SCR-060, decision 5).
pub struct RequestWithoutToken<'a> {
    pub method: &'a str,
    /// As in [`Request`].
    pub url: &'a str,
}

/// How old a proof may be, how far ahead its time may lie, and how long its `jti` may be.
#[derive(Clone, Copy)]
pub struct Limits {
    age: u64,
    ahead: u64,
    jti: usize,
}

impl Limits {
    /// `age` and `ahead` are in seconds, `jti` in bytes. None if `age` and `ahead` add up to more than
    /// 120: a proof would then outlive its entry in the [`ReplayCache`].
    #[must_use]
    pub fn new(age: u64, ahead: u64, jti: usize) -> Option<Self> {
        let sum = age.checked_add(ahead)?;
        (sum <= ENTRY_SECONDS).then_some(Self { age, ahead, jti })
    }
}

/// What makes a proof a fresh one.
pub struct Freshness<'a> {
    /// The server's time, in seconds since 1970.
    pub now: u64,
    /// The nonces that are valid now. None may have been made before a cache of this account was lost. A cache may be
    /// dropped while they live only when its device is refused before the `jti`. The cache given with them may be
    /// younger than a nonce when it is the first of its device or of the account's callers without a device: no proof
    /// of that caller was forgotten. One made again after such a drop, by a request that asked the standing just before
    /// the revocation, has forgotten that device's proofs: a noted corner (SCR-091, part 2). A cache that is thrown
    /// away, for a device that is unknown or revoked, stores nothing.
    pub nonces: &'a [&'a str],
}

/// The `jti`s that one device has used, and the latest time it was given. One for each registered device, and one of
/// the account for callers without a device (SCR-091): the caller keeps it and locks it over the one call of [`check`].
///
/// The [`Limits`] are the cache's and never change: under other limits, a proof whose entry has gone could be
/// young again. New limits need a new cache, which ends every nonce of the account.
pub struct ReplayCache {
    limits: Limits,
    max_entries: usize,
    latest: u64,
    /// When each entry was made, and the SHA-256 of its `jti`. The oldest is first, because `latest` never
    /// runs back.
    entries: VecDeque<(u64, [u8; 32])>,
    seen: BTreeSet<[u8; 32]>,
}

impl ReplayCache {
    #[must_use]
    pub fn new(max_entries: usize, limits: Limits) -> Self {
        Self {
            limits,
            max_entries,
            latest: 0,
            entries: VecDeque::new(),
            seen: BTreeSet::new(),
        }
    }

    /// The later of the time given and the latest one before it.
    fn advance(&mut self, now: u64) -> u64 {
        self.latest = self.latest.max(now);
        self.latest
    }

    /// Looks a `jti` up and stores it, in one step.
    fn remember(&mut self, jti: &str) -> Result<(), Refusal> {
        while let Some((made, id)) = self.entries.front()
            && self.latest.saturating_sub(*made) > ENTRY_SECONDS
        {
            self.seen.remove(id);
            self.entries.pop_front();
        }
        let id = Sha256::digest(jti).into();
        if self.seen.contains(&id) {
            return Err(Refusal::Replay);
        }
        if self.entries.len() >= self.max_entries {
            return Err(Refusal::CacheFull);
        }
        self.seen.insert(id);
        self.entries.push_back((self.latest, id));
        Ok(())
    }
}

/// All but the body holds. **Not an accepted request.**
///
/// It knows the key and the `bh` of its proof and nothing else of the request, so it cannot tell when it is
/// given the body of another one. The caller keeps it with its own request and finishes only that one with it.
#[must_use]
pub struct Checked {
    /// The registered key that the signature was checked with.
    key: [u8; 32],
    bh: String,
}

/// The device signed this request, body included, and for the first time.
#[must_use]
pub struct Accepted(());

/// Step 1, before the body is read. The time given is kept in the cache whatever the outcome; an entry is
/// made only when every check here has passed.
///
/// # Errors
/// The first [`Refusal`] that holds, or [`Error::UnusableStoredKey`].
pub fn check(
    proof: &[u8],
    budget: &mut Budget,
    device: Standing,
    request: &Request<'_>,
    freshness: &Freshness<'_>,
    cache: &mut ReplayCache,
) -> Result<Checked, Error> {
    let call = RequestWithoutToken {
        method: request.method,
        url: request.url,
    };
    let token = Token {
        sha256: &request.token_sha256,
        jkt: request.token_jkt,
    };
    step_1(proof, budget, device, &call, Some(&token), freshness, cache)
}

/// [`check`] for a call that has no access token. The device is the one that the body names, so the caller
/// has read the body. The cache is the one that the device's other requests use, or that of the account's callers
/// without a device.
///
/// `RevokedDevice` and `UnknownDevice` go to a sender who has shown nothing yet: the caller decides what a
/// client may hear of them.
///
/// # Errors
/// Those of [`check`], without `TokenKey` and `TokenHash`. A proof with `ath` is `ClaimsShape`.
pub fn check_without_token(
    proof: &[u8],
    budget: &mut Budget,
    device: Standing,
    request: &RequestWithoutToken<'_>,
    freshness: &Freshness<'_>,
    cache: &mut ReplayCache,
) -> Result<CheckedWithoutToken, Error> {
    step_1(proof, budget, device, request, None, freshness, cache).map(CheckedWithoutToken)
}

/// What a proof with `ath` must be bound to.
struct Token<'a> {
    sha256: &'a [u8; 32],
    jkt: &'a str,
}

/// Step 1 of both entries. Without a token the proof must have no `ath`.
fn step_1(
    proof: &[u8],
    budget: &mut Budget,
    device: Standing,
    request: &RequestWithoutToken<'_>,
    token: Option<&Token<'_>>,
    freshness: &Freshness<'_>,
    cache: &mut ReplayCache,
) -> Result<Checked, Error> {
    let now = cache.advance(freshness.now);
    let key = match device {
        Standing::Registered(key) => usable(&key)?,
        Standing::Revoked => return Err(Refusal::RevokedDevice.into()),
        Standing::Unknown => return Err(Refusal::UnknownDevice.into()),
    };

    let left = budget.bytes.checked_sub(proof.len());
    budget.bytes = left.ok_or(Refusal::TooLarge)?;
    let compact = Compact::split(proof).ok_or(Refusal::CompactForm)?;
    check_header(&compact.header, budget, &key, token)?;
    if !verifies(&key, compact.signed, &compact.signature) {
        return Err(Refusal::Signature.into());
    }

    // Nothing above this line has looked at a claim.
    let mut claims: Claims = object(
        &compact.claims,
        budget,
        Refusal::ClaimsJson,
        Refusal::ClaimsShape,
    )?;
    check_claims(&claims, request, token, freshness.nonces, cache.limits, now)?;
    cache.remember(&claims.jti)?;
    Ok(Checked {
        key: key.to_bytes(),
        bh: std::mem::take(&mut claims.bh),
    })
}

impl Checked {
    /// Step 2, with the standing of the device looked up again and the SHA-256 of the body as it was
    /// sent. When it refuses, the `jti` stays used.
    ///
    /// # Errors
    /// `RevokedDevice`; `UnknownDevice`, also when the device is registered with another key by now; or
    /// `Body`.
    pub fn finish(self, device: Standing, body_sha256: &[u8; 32]) -> Result<Accepted, Refusal> {
        match device {
            Standing::Registered(key) if key != self.key => Err(Refusal::UnknownDevice),
            Standing::Registered(_) if self.bh == base64url(body_sha256) => Ok(Accepted(())),
            Standing::Registered(_) => Err(Refusal::Body),
            Standing::Revoked => Err(Refusal::RevokedDevice),
            Standing::Unknown => Err(Refusal::UnknownDevice),
        }
    }
}

/// [`Checked`] for a call without a token. A type of its own, so that neither result can stand for the other.
#[must_use]
pub struct CheckedWithoutToken(Checked);

/// [`Accepted`] for a call without a token. **It says nothing of a token**: a caller that needs one asks for
/// [`Accepted`].
#[must_use]
pub struct AcceptedWithoutToken(());

impl CheckedWithoutToken {
    /// Step 2, as [`Checked::finish`].
    ///
    /// # Errors
    /// Those of [`Checked::finish`].
    pub fn finish(
        self,
        device: Standing,
        body_sha256: &[u8; 32],
    ) -> Result<AcceptedWithoutToken, Refusal> {
        self.0
            .finish(device, body_sha256)
            .map(|Accepted(())| AcceptedWithoutToken(()))
    }
}

fn usable(key: &[u8; 32]) -> Result<VerifyingKey, Error> {
    VerifyingKey::from_bytes(key)
        .ok()
        .filter(|key| !key.is_weak())
        .ok_or(Error::UnusableStoredKey)
}

/// The compact form of a JWS (RFC 7515, 7.1), decoded.
struct Compact<'a> {
    /// The first part, the dot and the second part, as received.
    signed: &'a [u8],
    header: Vec<u8>,
    /// Wiped, because the nonce and `ath` are in it.
    claims: Zeroizing<Vec<u8>>,
    signature: [u8; 64],
}

impl<'a> Compact<'a> {
    fn split(proof: &'a [u8]) -> Option<Self> {
        let mut parts = proof.split(|&byte| byte == b'.');
        let (header, claims, signature) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            signed: proof.get(..=header.len() + claims.len())?,
            header: decode(header)?,
            claims: Zeroizing::new(decode(claims)?),
            signature: decode(signature)?.try_into().ok()?,
        })
    }
}

/// The key that the header names, to look up whose it is (SCR-070, decision 5). **Only an index: nobody has checked
/// anything.** The proof is then checked with the key that is stored, by [`check_without_token`], which takes a budget of
/// its own. None if the budget runs out, or if there is no such key to read.
#[must_use]
pub fn key_to_look_up(proof: &[u8], budget: &mut Budget) -> Option<[u8; 32]> {
    budget.bytes = budget.bytes.checked_sub(proof.len())?;
    let json = Compact::split(proof)?.header;
    let header: Header = object(&json, budget, Refusal::HeaderJson, Refusal::HeaderShape).ok()?;
    decode(header.jwk.get("x")?.as_bytes())?.try_into().ok()
}

// No `Debug` on what is read from a proof (INV-7).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    typ: String,
    alg: String,
    /// A map, so that a key of another type is refused for its algorithm first.
    jwk: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    jti: String,
    htm: String,
    htu: String,
    iat: u64,
    /// None only when the member is not there: each entry has its own rule for that. `null` is refused.
    #[serde(default, deserialize_with = "text_if_there")]
    ath: Option<String>,
    /// Optional, so that a missing one is `FreshNonce`.
    nonce: Option<String>,
    bh: String,
}

/// Runs only when the member is there, so `null` is a wrong type and not an absent member.
fn text_if_there<'de, D: Deserializer<'de>>(value: D) -> Result<Option<String>, D::Error> {
    String::deserialize(value).map(Some)
}

// Not `Zeroizing<String>`: to read into that, `zeroize` needs a feature that is off.
impl Drop for Claims {
    fn drop(&mut self) {
        self.ath.zeroize();
        self.nonce.zeroize();
    }
}

/// Reads one JSON object. `inkfold_wire` also reads a struct from an array, so the first byte is looked at.
fn object<T: DeserializeOwned>(
    json: &[u8],
    budget: &mut Budget,
    not_json: Refusal,
    wrong_shape: Refusal,
) -> Result<T, Refusal> {
    let value = read(json, budget).map_err(|error| match error {
        JsonError::BytesSpent | JsonError::ItemsSpent | JsonError::DepthSpent => Refusal::TooLarge,
        JsonError::DuplicateKey | JsonError::Malformed => not_json,
        JsonError::WrongShape | JsonError::Unwritable => wrong_shape,
    })?;
    if json.trim_ascii_start().starts_with(b"{") {
        Ok(value)
    } else {
        Err(wrong_shape)
    }
}

fn check_header(
    json: &[u8],
    budget: &mut Budget,
    key: &VerifyingKey,
    token: Option<&Token<'_>>,
) -> Result<(), Refusal> {
    let header: Header = object(json, budget, Refusal::HeaderJson, Refusal::HeaderShape)?;
    let member = |name| header.jwk.get(name).map(String::as_str);
    let ours = base64url(key.as_bytes());

    if header.typ != "dpop+jwt" {
        return Err(Refusal::Type);
    }
    if header.alg != "EdDSA" {
        return Err(Refusal::Algorithm);
    }
    let x = match (member("kty"), member("crv"), member("x")) {
        (Some("OKP"), Some("Ed25519"), Some(x)) if header.jwk.len() == 3 => x,
        _ => return Err(Refusal::KeyForm),
    };
    if x != ours {
        return Err(Refusal::OtherKey);
    }
    if token.is_some_and(|token| thumbprint(&ours) != token.jkt) {
        return Err(Refusal::TokenKey);
    }
    Ok(())
}

fn check_claims(
    claims: &Claims,
    request: &RequestWithoutToken<'_>,
    token: Option<&Token<'_>>,
    nonces: &[&str],
    limits: Limits,
    now: u64,
) -> Result<(), Refusal> {
    let binding = match (token, &claims.ath) {
        (Some(token), Some(ath)) => Some((token, ath)),
        (None, None) => None,
        _ => return Err(Refusal::ClaimsShape),
    };
    if claims.htm != request.method {
        return Err(Refusal::Method);
    }
    if !same_url(&claims.htu, request.url) {
        return Err(Refusal::Url);
    }
    if let Some((token, ath)) = binding {
        let ours = Zeroizing::new(base64url(token.sha256));
        if !bool::from(ours.as_bytes().ct_eq(ath.as_bytes())) {
            return Err(Refusal::TokenHash);
        }
    }
    if now.saturating_sub(claims.iat) > limits.age {
        return Err(Refusal::TooOld);
    }
    if claims.iat.saturating_sub(now) > limits.ahead {
        return Err(Refusal::TooFarAhead);
    }
    if claims.jti.is_empty() || claims.jti.len() > limits.jti {
        return Err(Refusal::Jti);
    }
    let nonce = claims.nonce.as_ref().ok_or(Refusal::FreshNonce)?;
    // Every valid nonce is compared: no stop at the first that fits.
    let known = nonces.iter().fold(Choice::from(0), |known, valid| {
        known | valid.as_bytes().ct_eq(nonce.as_bytes())
    });
    if !bool::from(known) {
        return Err(Refusal::FreshNonce);
    }
    Ok(())
}

/// Ed25519, strictly: `s` is reduced, and neither the key nor `R` has a small order.
fn verifies(key: &VerifyingKey, message: &[u8], signature: &[u8; 64]) -> bool {
    let signature = Signature::from_bytes(signature);
    key.verify_strict(message, &signature).is_ok()
}

/// The RFC 7638 thumbprint of an Ed25519 key, from the text of its `x`.
fn thumbprint(x: &str) -> String {
    let key = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    base64url(&Sha256::digest(key))
}

/// Byte for byte up to the first `?` or `#`. Nothing is normalised.
fn same_url(left: &str, right: &str) -> bool {
    let cut = |url: &str| url.find(['?', '#']).unwrap_or(url.len());
    left[..cut(left)] == right[..cut(right)]
}

/// Base64url without padding (RFC 4648, 5).
fn base64url(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let mut three = [0; 3];
        three[..chunk.len()].copy_from_slice(chunk);
        let [a, b, c] = three;
        let sixes = [a >> 2, a << 4 | b >> 4, b << 2 | c >> 6, c];
        // One letter more than there are bytes.
        for six in &sixes[..=chunk.len()] {
            text.push(char::from(LETTERS[usize::from(six & 63)]));
        }
    }
    text
}

/// The other way. None for any text that [`base64url`] does not write, so one value has one spelling.
fn decode(text: &[u8]) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(text.len() * 3 / 4);
    // Bits that are read and not yet written, fewer than 8 of them after each letter.
    let (mut held, mut bits) = (0_u16, 0);
    for &letter in text {
        let six = match letter {
            b'A'..=b'Z' => letter - b'A',
            b'a'..=b'z' => letter - b'a' + 26,
            b'0'..=b'9' => letter - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        held = held << 6 | u16::from(six);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            let [_, byte] = (held >> bits).to_be_bytes();
            bytes.push(byte);
            held &= (1 << bits) - 1;
        }
    }
    // 6 bits left is a letter too many. Fewer belong to no byte and must be zero.
    (bits < 6 && held == 0).then_some(bytes)
}
