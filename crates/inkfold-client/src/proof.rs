//! The proof of a request (SCR-045), and the one of SCR-060, decision 5, for a call without a token.

use std::fmt;

use inkfold_wire::{Bytes, FixedBytes, write};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::platform::{DeviceKey, Method};

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests;

/// Why this request did not leave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotSent {
    /// The system gives no randomness.
    NoRandomness,
    /// The device key did not sign.
    NoSignature,
    /// What the device key gave is not 64 bytes long.
    WrongSignature,
    /// The proof could not be written as JSON.
    Unwritable,
    /// The address has a `?` or a `#`. A proof does not cover what follows (SCR-045, decision 7).
    Query,
}

impl fmt::Display for NotSent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoRandomness => "the system gives no randomness",
            Self::NoSignature => "the device key did not sign",
            Self::WrongSignature => "the device key gave no Ed25519 signature",
            Self::Unwritable => "the proof could not be written",
            Self::Query => "the address has a query or a fragment",
        })
    }
}

impl std::error::Error for NotSent {}

/// What a proof is over, but for its `jti`.
pub(crate) struct Claims<'a> {
    pub method: Method,
    /// Exactly as sent.
    pub url: &'a str,
    /// Seconds since 1970, by the server's clock as far as it is known.
    pub now: u64,
    pub token: Option<&'a str>,
    pub nonce: Option<&'a str>,
    /// Empty for a request without a body.
    pub body: &'a [u8],
}

/// A new proof with a `jti` of its own.
pub(crate) async fn make(
    key: &impl DeviceKey,
    claims: &Claims<'_>,
) -> Result<Zeroizing<String>, NotSent> {
    let jti = fresh_jti(getrandom::fill)?;
    with_jti(key, claims, &jti).await
}

/// 16 random bytes in base64url.
fn fresh_jti<E>(fill: impl FnOnce(&mut [u8]) -> Result<(), E>) -> Result<String, NotSent> {
    let mut bytes = [0; 16];
    fill(&mut bytes).map_err(|_| NotSent::NoRandomness)?;
    Ok(FixedBytes(bytes).to_text())
}

/// The members stand in the order of the worked example of SCR-045. Each text is put together by `concat`, which
/// reserves its whole length first: a string that grows leaves its old buffer behind, and `ath` is in it.
async fn with_jti(
    key: &impl DeviceKey,
    claims: &Claims<'_>,
    jti: &str,
) -> Result<Zeroizing<String>, NotSent> {
    let x = FixedBytes(key.public()).to_text();
    let header = [
        r#"{"typ":"dpop+jwt","alg":"EdDSA","jwk":{"kty":"OKP","crv":"Ed25519","x":""#,
        &x,
        r#""}}"#,
    ];
    let ath = claims.token.map(|token| sha256(token.as_bytes()));
    let (ath_name, ath, ath_end) = match &ath {
        Some(ath) => (r#","ath":""#, ath.as_str(), "\""),
        None => ("", "", ""),
    };
    let nonce = claims.nonce.map(quoted).transpose()?;
    let (nonce_name, nonce) = match &nonce {
        Some(nonce) => (r#","nonce":"#, nonce.as_str()),
        None => ("", ""),
    };
    let payload = [
        r#"{"jti":"#,
        &quoted(jti)?,
        r#","htm":"#,
        &quoted(claims.method.as_str())?,
        r#","htu":"#,
        &quoted(claims.url)?,
        r#","iat":"#,
        &claims.now.to_string(),
        ath_name,
        ath,
        ath_end,
        nonce_name,
        nonce,
        r#","bh":""#,
        &sha256(claims.body),
        r#""}"#,
    ];
    let input = Zeroizing::new([&*part(&header), ".", &part(&payload)].concat());
    let signature = key.sign(input.as_bytes()).await;
    let signature = signature.map_err(|_| NotSent::NoSignature)?;
    let signature: [u8; 64] = signature.try_into().map_err(|_| NotSent::WrongSignature)?;
    let signature = FixedBytes(signature).to_text();
    Ok(Zeroizing::new([&*input, ".", &signature].concat()))
}

/// The base64url of a text in pieces.
fn part(pieces: &[&str]) -> Zeroizing<String> {
    let mut bytes = Bytes(pieces.concat().into_bytes());
    let text = Zeroizing::new(bytes.to_text());
    bytes.0.zeroize();
    text
}

/// A JSON string, with its quotes. Not for a secret.
fn quoted(text: &str) -> Result<String, NotSent> {
    let json = write(text).map_err(|_| NotSent::Unwritable)?;
    String::from_utf8(json).map_err(|_| NotSent::Unwritable)
}

/// The base64url of the SHA-256.
fn sha256(bytes: &[u8]) -> Zeroizing<String> {
    let mut hash = FixedBytes::<32>(Sha256::digest(bytes).into());
    let text = Zeroizing::new(hash.to_text());
    hash.0.zeroize();
    text
}
