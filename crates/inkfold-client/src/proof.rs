//! The proof of a request (SCR-045), and the one of SCR-060, decision 5, for a call without a token.

use std::fmt;

use inkfold_wire::{Bytes, FixedBytes, write};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::platform::{DeviceKey, Method};

#[cfg(all(test, not(target_arch = "wasm32")))]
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
}

impl fmt::Display for NotSent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoRandomness => "the system gives no randomness",
            Self::NoSignature => "the device key did not sign",
            Self::WrongSignature => "the device key gave no Ed25519 signature",
            Self::Unwritable => "the proof could not be written",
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

/// The members stand in the order of the worked example of SCR-045.
#[derive(Serialize)]
struct Header<'a> {
    typ: &'a str,
    alg: &'a str,
    jwk: Jwk<'a>,
}

#[derive(Serialize)]
struct Jwk<'a> {
    kty: &'a str,
    crv: &'a str,
    x: FixedBytes<32>,
}

#[derive(Serialize)]
struct Payload<'a> {
    jti: &'a str,
    htm: &'a str,
    htu: &'a str,
    iat: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    ath: Option<FixedBytes<32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<&'a str>,
    bh: FixedBytes<32>,
}

/// A new proof with a `jti` of its own.
pub(crate) async fn make(key: &impl DeviceKey, claims: &Claims<'_>) -> Result<String, NotSent> {
    let jti = fresh_jti(getrandom::fill)?;
    with_jti(key, claims, &jti).await
}

/// 16 random bytes in base64url.
fn fresh_jti<E>(fill: impl FnOnce(&mut [u8]) -> Result<(), E>) -> Result<String, NotSent> {
    let mut bytes = [0; 16];
    fill(&mut bytes).map_err(|_| NotSent::NoRandomness)?;
    Ok(FixedBytes(bytes).to_text())
}

async fn with_jti(key: &impl DeviceKey, claims: &Claims<'_>, jti: &str) -> Result<String, NotSent> {
    let header = Header {
        typ: "dpop+jwt",
        alg: "EdDSA",
        jwk: Jwk {
            kty: "OKP",
            crv: "Ed25519",
            x: FixedBytes(key.public()),
        },
    };
    let payload = Payload {
        jti,
        htm: claims.method.as_str(),
        htu: claims.url,
        iat: claims.now,
        ath: claims.token.map(|token| sha256(token.as_bytes())),
        nonce: claims.nonce,
        bh: sha256(claims.body),
    };
    let mut proof = format!("{}.{}", part(&header)?, part(&payload)?);
    let signature = key.sign(proof.as_bytes()).await;
    let signature = signature.map_err(|_| NotSent::NoSignature)?;
    let signature: [u8; 64] = signature.try_into().map_err(|_| NotSent::WrongSignature)?;
    proof.push('.');
    proof.push_str(&FixedBytes(signature).to_text());
    Ok(proof)
}

fn part(value: &impl Serialize) -> Result<String, NotSent> {
    let json = write(value).map_err(|_| NotSent::Unwritable)?;
    Ok(Bytes(json).to_text())
}

fn sha256(bytes: &[u8]) -> FixedBytes<32> {
    FixedBytes(Sha256::digest(bytes).into())
}
