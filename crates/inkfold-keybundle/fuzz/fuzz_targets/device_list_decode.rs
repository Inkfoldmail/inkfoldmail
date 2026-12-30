#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as a device list: as they are, and with their last 64 bytes replaced by a good signature over the rest, so
//! that the fields are reached.
//!
//! The key is the published one of RFC 8032, 7.1, "TEST 1".

use std::sync::LazyLock;

use inkfold_crypto::ed25519::{SigningKey, sign as sign_bytes};
use inkfold_crypto::labels::DEVICE_LIST;
use inkfold_keybundle::device_list::{BUDGET, Step, may_follow, read, sign};
use inkfold_keybundle::{AikPublic, Budget, ReadError};
use libfuzzer_sys::fuzz_target;

const RFC_8032: &str = include_str!("../../../../vectors/third-party/dpop/rfc8032.txt");

static AIK: LazyLock<SigningKey> = LazyLock::new(|| SigningKey::from_seed(&key("SECRET KEY:")));
static PIN: LazyLock<AikPublic> = LazyLock::new(|| AikPublic(key("PUBLIC KEY:")));

/// Above the largest list and below the length that the smoke test allows an input, so that some are over it.
const BYTES: usize = 8192;

/// The 32 bytes in the two lines behind the first line that is `name`. TEST 1 is the first in the file.
fn key(name: &str) -> [u8; 32] {
    let mut lines = RFC_8032.lines().map(str::trim).skip_while(|l| *l != name);
    let hex: String = lines.by_ref().skip(1).take(2).collect();
    core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..][..2], 16).unwrap())
}

fn check(bytes: &[u8]) -> Result<(), ReadError> {
    let given = Budget {
        bytes: BYTES,
        fields: BUDGET.fields + 1,
    };
    let mut left = given.clone();
    let result = read(&PIN, bytes, &mut left);
    if bytes.len() > BYTES {
        assert!(matches!(result, Err(ReadError::OverBudget)));
        assert_eq!(left, given);
    } else {
        assert!(!matches!(result, Err(ReadError::OverBudget)));
        assert_eq!((left.bytes, left.fields), (BYTES - bytes.len(), 1));
    }
    // What is accepted is written again as the same signed part.
    result.map(|list| {
        let again = sign(list.list(), &AIK).unwrap();
        assert_eq!(again.len(), bytes.len());
        assert_eq!(&again[..again.len() - 64], list.signed_part());
        assert_eq!(may_follow(&list, &list), Step::Same);
    })
}

fuzz_target!(|input: &[u8]| {
    let _ = check(input);

    let Some((part, _)) = input.split_last_chunk::<64>() else {
        return;
    };
    if let Ok(signature) = sign_bytes(DEVICE_LIST, &AIK, part) {
        let result = check(&[part, &signature].concat());
        assert_ne!(result, Err(ReadError::NotSigned));
    }
});
