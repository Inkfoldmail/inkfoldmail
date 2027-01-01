//! The tests of card T22b2. The proofs are signed here with test keys and checked by the real `dpop`.

use std::sync::mpsc::channel;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use inkfold_wire::{AccountId, Budget, Bytes, DeviceId, write};
use rand_core::RngCore;
use sha2::{Digest, Sha256};

use super::{AccountProofs, NoRandomness, Nonce, Proofs, Settings};
use crate::dpop::Refusal::{self, *};
use crate::dpop::{Error, Limits, Request, RequestWithoutToken, Standing};

mod devices;
mod nonces;
mod shared;
mod time;

const URL: &str = "https://vault.example.org/jmap";
const TOKEN: &[u8] = b"example-access-token-1";
const BODY: &[u8] = b"{}";
/// The thumbprint of the published key (RFC 8037, A.3).
const JKT: &str = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";
const ALICE: AccountId = AccountId([1; 16]);
const BOB: AccountId = AccountId([2; 16]);
const PHONE: DeviceId = DeviceId([3; 16]);
const LAPTOP: DeviceId = DeviceId([4; 16]);
/// *R* in these tests.
const PERIOD: u64 = 300;

/// The two check functions.
#[derive(Clone, Copy, Debug)]
enum Entry {
    WithToken,
    WithoutToken,
}
use Entry::{WithToken, WithoutToken};

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn base64url(bytes: &[u8]) -> String {
    let json = String::from_utf8(write(&Bytes(bytes.to_vec())).unwrap()).unwrap();
    json.trim_matches('"').to_owned()
}

/// The published test key of RFC 8037, A.1. It protects nothing.
fn published_key() -> SigningKey {
    let seed = [
        0x9d61_b19d_effd_5a60_ba84_4af4_92ec_2cc4_u128,
        0x4449_c569_7b32_6919_703b_ac03_1cae_7f60,
    ];
    SigningKey::from_bytes(&seed.map(u128::to_be_bytes).concat().try_into().unwrap())
}

/// A key that no device here has, made from the published one.
fn strange_key() -> SigningKey {
    SigningKey::from_bytes(&sha256(&published_key().to_bytes()))
}

fn device() -> Standing {
    Standing::Registered(published_key().verifying_key().to_bytes())
}

fn proofs(max_entries: usize) -> Proofs {
    Proofs::new(Settings {
        max_entries,
        limits: Limits::new(60, 60, 64).unwrap(),
        nonce_seconds: PERIOD,
    })
}

/// A proof for this entry that names the registered key and is signed with `key`.
fn signed(entry: Entry, key: &SigningKey, jti: &str, iat: u64, nonce: Option<&str>) -> String {
    let x = base64url(published_key().verifying_key().as_bytes());
    let header = format!(
        r#"{{"typ":"dpop+jwt","alg":"EdDSA","jwk":{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}}}"#
    );
    let ath = match entry {
        WithToken => format!(r#""ath":"{}","#, base64url(&sha256(TOKEN))),
        WithoutToken => String::new(),
    };
    let nonce = nonce.map_or(String::new(), |nonce| format!(r#""nonce":"{nonce}","#));
    let bh = base64url(&sha256(BODY));
    let claims = format!(
        r#"{{"jti":"{jti}","htm":"POST","htu":"{URL}","iat":{iat},{ath}{nonce}"bh":"{bh}"}}"#
    );
    let input = [header, claims]
        .map(|part| base64url(part.as_bytes()))
        .join(".");
    let signature = base64url(&key.sign(input.as_bytes()).to_bytes());
    format!("{input}.{signature}")
}

fn proof(entry: Entry, jti: &str, iat: u64, nonce: &Nonce) -> String {
    signed(entry, &published_key(), jti, iat, Some(nonce.as_str()))
}

/// [`ask_on`] for the phone.
fn ask_as(
    standing: Standing,
    account: &AccountProofs,
    entry: Entry,
    proof: &str,
    now: u64,
) -> Result<u64, Refusal> {
    ask_on(Some(PHONE), standing, account, entry, proof, now)
}

/// Both steps. The time that the check gives out, or why it refuses. `None` is a caller without a device, which has no
/// token.
fn ask_on(
    id: Option<DeviceId>,
    standing: Standing,
    account: &AccountProofs,
    entry: Entry,
    proof: &str,
    now: u64,
) -> Result<u64, Refusal> {
    let mut budget = Budget {
        bytes: 4096,
        items: 13,
        depth: 2,
    };
    let (proof, budget, body) = (proof.as_bytes(), &mut budget, sha256(BODY));
    let result = match entry {
        WithToken => {
            let request = Request {
                method: "POST",
                url: URL,
                token_sha256: sha256(TOKEN),
                token_jkt: JKT,
            };
            account
                .check(id.unwrap(), proof, budget, standing, &request, now)
                .map(|(checked, time)| (checked.finish(standing, &body).err(), time))
        }
        WithoutToken => {
            let request = RequestWithoutToken {
                method: "POST",
                url: URL,
            };
            account
                .check_without_token(id, proof, budget, standing, &request, now)
                .map(|(checked, time)| (checked.finish(standing, &body).err(), time))
        }
    };
    match result {
        Ok((step_2, time)) => {
            assert_eq!(step_2, None);
            Ok(time)
        }
        Err(Error::Refused(refusal)) => Err(refusal),
        Err(Error::UnusableStoredKey) => panic!("the store is blamed"),
    }
}

fn ask(account: &AccountProofs, entry: Entry, proof: &str, now: u64) -> Result<u64, Refusal> {
    ask_as(device(), account, entry, proof, now)
}

/// Is a proof with this nonce, good but for it, accepted at `now`?
fn serves(account: &AccountProofs, jti: &str, nonce: &Nonce, now: u64) -> bool {
    match ask(account, WithToken, &proof(WithToken, jti, now, nonce), now) {
        Ok(_) => true,
        Err(FreshNonce) => false,
        Err(other) => panic!("{other}"),
    }
}
