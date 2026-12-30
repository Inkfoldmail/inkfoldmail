#![forbid(unsafe_code)]
#![no_main]
//! The check of a `DPoP` proof (SCR-045; without a token SCR-060), by the first byte of the input:
//!
//! - `s`: the rest is the claims, behind the good header, signed with the test key;
//! - `h`: the rest is a header, a zero byte and the claims, signed the same way;
//! - `t`: as `s`, given to the entry for calls without a token;
//! - anything else: the rest is the whole proof. Nobody signed it, so it is never accepted.
//!
//! Both entries get the same request, and no proof is accepted by both.

use ed25519_dalek::{Signer, SigningKey};
use inkfold_authsvc::dpop::{
    Error, Freshness, Limits, Refusal, ReplayCache, Request, RequestWithoutToken, Standing, check,
    check_without_token, key_to_look_up,
};
use inkfold_wire::Budget;
use libfuzzer_sys::fuzz_target;

/// The published test key of RFC 8037, A.1. It protects nothing.
const KEY: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];
/// The SHA-256 of `example-access-token-1`.
const TOKEN: [u8; 32] = [
    0xb5, 0x37, 0xed, 0x24, 0x40, 0xe2, 0xa6, 0x4a, 0x6e, 0x0f, 0x22, 0x59, 0xd1, 0x82, 0x95, 0x4a,
    0x2c, 0xa2, 0x42, 0xaf, 0xe0, 0xcb, 0x2e, 0x84, 0x5d, 0x3a, 0x9d, 0xfb, 0x36, 0x0c, 0xa2, 0x7b,
];
const HEADER: &[u8] = br#"{"typ":"dpop+jwt","alg":"EdDSA","jwk":{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}}"#;
const BUDGET: Budget = Budget {
    bytes: 4096,
    items: 32,
    depth: 4,
};

fn base64url(bytes: &[u8]) -> String {
    let letters: Vec<char> = ('A'..='Z')
        .chain('a'..='z')
        .chain('0'..='9')
        .chain(['-', '_'])
        .collect();
    let bits: Vec<u8> = bytes
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |at| byte >> at & 1))
        .collect();
    bits.chunks(6)
        .map(|six| {
            let value = six.iter().fold(0, |value, bit| value << 1 | bit) << (6 - six.len());
            letters[usize::from(value)]
        })
        .collect()
}

fn sign(header: &[u8], claims: &[u8]) -> Vec<u8> {
    let input = format!("{}.{}", base64url(header), base64url(claims));
    let signature = SigningKey::from_bytes(&KEY).sign(input.as_bytes());
    format!("{input}.{}", base64url(&signature.to_bytes())).into_bytes()
}

fuzz_target!(|input: &[u8]| {
    let Some((&kind, rest)) = input.split_first() else {
        return;
    };
    let (proof, signed) = match kind {
        b's' | b't' => (sign(HEADER, rest), true),
        b'h' => {
            let at = rest.iter().position(|&byte| byte == 0);
            let (header, claims) = rest.split_at(at.unwrap_or(rest.len()));
            (sign(header, claims.get(1..).unwrap_or_default()), true)
        }
        _ => (rest.to_vec(), false),
    };

    let key = SigningKey::from_bytes(&KEY).verifying_key().to_bytes();
    let request = Request {
        method: "POST",
        url: "https://vault.example.org/jmap",
        token_sha256: TOKEN,
        token_jkt: "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
    };
    let request_without_token = RequestWithoutToken {
        method: request.method,
        url: request.url,
    };
    let freshness = Freshness {
        now: 1_798_502_400,
        nonces: &["example-nonce-0", "example-nonce-1"],
    };
    let new_cache = || ReplayCache::new(1, Limits::new(60, 60, 64).unwrap());
    let run = |with_token: bool, cache: &mut ReplayCache| {
        let mut left = BUDGET;
        let device = Standing::Registered(key);
        let error = if with_token {
            check(&proof, &mut left, device, &request, &freshness, cache).err()
        } else {
            let request = &request_without_token;
            check_without_token(&proof, &mut left, device, request, &freshness, cache).err()
        };
        assert!(left.bytes <= BUDGET.bytes && left.items <= BUDGET.items);
        error
    };
    let mut left = BUDGET;
    let named = key_to_look_up(&proof, &mut left);
    assert!(left.bytes <= BUDGET.bytes && left.items <= BUDGET.items);
    let with_token = kind != b't';
    let mut cache = new_cache();
    let first = run(with_token, &mut cache);
    if first.is_none() {
        assert!(signed, "nobody signed this proof");
        assert_eq!(named, Some(key));
        let replay = Some(Error::Refused(Refusal::Replay));
        assert_eq!(run(with_token, &mut cache), replay);
        let other_kind = Some(Error::Refused(Refusal::ClaimsShape));
        assert_eq!(run(!with_token, &mut new_cache()), other_kind);
    } else {
        // A refusal leaves nothing behind that changes the next answer.
        assert_eq!(run(with_token, &mut cache), first);
    }
});
