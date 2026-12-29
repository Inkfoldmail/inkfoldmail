//! What we refuse in signature fields and key records before the library verifies.

use crate::results::DkimResult;
use crate::tags::{Tags, base64, rsa_bits};
use mail_auth::dkim::DomainKey;
use mail_auth::dns::TxtRecordParser;

/// RFC 8301, 3.2.
const SMALLEST_RSA_KEY: usize = 1024;

/// The library's parse of the records we allow. It answers a refused record like one it cannot read.
pub(crate) fn parse_key(records: &[Vec<u8>]) -> mail_auth::Result<DomainKey> {
    let allowed: Vec<Vec<u8>> = records
        .iter()
        .filter(|record| is_allowed(record))
        .cloned()
        .collect();
    DomainKey::parse_records(&allowed)
}

fn is_allowed(record: &[u8]) -> bool {
    let Some(tags) = Tags::parse(record) else {
        return false;
    };
    // The library takes a missing or an empty `k=` for RSA, so everything but Ed25519 is measured.
    let strong = tags
        .get("k")
        .is_some_and(|key| key.eq_ignore_ascii_case(b"ed25519"))
        || tags
            .get("p")
            .and_then(base64)
            .and_then(|der| rsa_bits(&der))
            .is_some_and(|bits| bits >= SMALLEST_RSA_KEY);
    strong
        && tags.lists("h", |hash| hash == b"sha256").unwrap_or(true)
        && tags
            .lists("s", |service| service == b"*" || service == b"email")
            .unwrap_or(true)
}

/// Our own verdict on a `DKIM-Signature` field, or `None` when the library may verify it.
///
/// A defect of the field itself is `neutral` (RFC 8601, 2.7.1); only a key record earns `permerror`.
pub(crate) fn refuse_signature(tags: Option<&Tags<'_>>, now: u64) -> Option<DkimResult> {
    let sound = tags.is_some_and(|tags| {
        ["a", "b", "bh", "d", "h", "s", "v"].iter().all(|tag| tags.get(tag).is_some())
            // The library reads an `x=` that is no number as "never expires".
            && tags.get("x").is_none_or(|x| seconds(x).is_some_and(|expires| expires > now))
            // Not `i`, which is an identity here.
            && numbers(tags, &["t", "l"])
    });
    (!sound).then_some(DkimResult::Neutral)
}

/// A number, digits only; one too large for the type is as good as the largest.
fn seconds(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(digits.iter().fold(0u64, |sum, digit| {
        sum.saturating_mul(10)
            .saturating_add(u64::from(digit - b'0'))
    }))
}

/// Whether each of these tags is a number, if it is there. In any other value the library stops at the first
/// byte that is no digit and reads on from there: `t=zh=from` gives it an `h=` that we do not see.
fn numbers(tags: &Tags<'_>, names: &[&str]) -> bool {
    names
        .iter()
        .all(|name| tags.get(name).is_none_or(|value| seconds(value).is_some()))
}

const ARC_NUMBERS: &[&str] = &["i", "l", "t", "x"];

/// Whether an `ARC-Seal` field makes the chain fail (RFC 8617, 4.1.3).
pub(crate) fn refuse_seal(value: &[u8]) -> bool {
    Tags::parse(value).is_none_or(|tags| {
        tags.get("a").is_none() || tags.get("s").is_none() || !numbers(&tags, ARC_NUMBERS)
    })
}

/// Whether an `ARC-Message-Signature` field makes the chain fail (RFC 8617, 4.1.2).
pub(crate) fn refuse_arc_signature(value: &[u8]) -> bool {
    Tags::parse(value).is_none_or(|tags| {
        tags.get("a").is_none()
            || !numbers(&tags, ARC_NUMBERS)
            || tags.lists("h", |field| field.eq_ignore_ascii_case(b"arc-seal")) == Some(true)
    })
}
