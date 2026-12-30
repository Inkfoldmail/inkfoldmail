#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as a Directory: as they are, and with their last 64 bytes replaced by a good signature over the rest, so
//! that the fields are reached.
//!
//! The key is the disposable one of SCR-088.

use std::sync::LazyLock;

use inkfold_signed::directory::{BUDGET, Contents, Refusal, Row, read, write};
use inkfold_signed::ed25519::{SigningKey, sign};
use inkfold_signed::fields::{self, Budget};
use inkfold_signed::labels::DIRECTORY;
use libfuzzer_sys::fuzz_target;

static KEY: LazyLock<SigningKey> = LazyLock::new(|| SigningKey::from_seed(&[0x0b; 32]));

/// Below the length that the smoke test allows an input, so that some are over it.
const BYTES: usize = 8192;

fn decode(bytes: &[u8]) -> Result<(), Refusal> {
    let given = Budget {
        bytes: BYTES,
        fields: BUDGET.fields + 1,
    };
    let mut left = given.clone();
    let result = read(&KEY.public_half(), bytes.to_vec().into(), &mut left);
    if bytes.len() > BYTES {
        assert!(matches!(result, Err(Refusal::OverBudget)));
        assert_eq!(left, given);
    } else {
        assert!(!matches!(result, Err(Refusal::OverBudget)));
        assert_eq!((left.bytes, left.fields), (BYTES - bytes.len(), 1));
    }
    let directory = result?;
    assert_eq!(directory.received(), bytes);
    written_again(&bytes[..bytes.len() - 64], directory.version());
    Ok(())
}

/// What is accepted is written again as the same signed part. The reader gives out no field, so they are taken from the
/// bytes here.
fn written_again(part: &[u8], version: u64) {
    let mut budget = BUDGET;
    let [first, expires_at, domains, entries, dir_key, install_id] =
        fields::read(DIRECTORY, part, &mut budget).unwrap();
    assert_eq!(first.u64(), Ok(version));
    let domains = domains.list(&mut budget).unwrap();
    let domains: Vec<_> = domains.iter().map(|name| name.text().unwrap()).collect();
    let (rows, rest) = entries.bytes().as_chunks::<48>();
    assert!(rest.is_empty());
    let row = |row: &[u8; 48]| Row {
        hmac_addr: core::array::from_fn(|i| row[i]),
        account: core::array::from_fn(|i| row[32 + i]),
    };
    let contents = Contents {
        version,
        expires_at: expires_at.u64().unwrap(),
        domains: &domains,
        rows: &rows.iter().map(row).collect::<Vec<_>>(),
        dir_key: dir_key.array().unwrap(),
        install_id: install_id.array().unwrap(),
    };
    let again = write(&contents, &KEY).unwrap();
    assert_eq!(again[..again.len() - 64], *part);
}

fuzz_target!(|input: &[u8]| {
    let _ = decode(input);

    let Some((part, _)) = input.split_last_chunk::<64>() else {
        return;
    };
    if let Ok(signature) = sign(DIRECTORY, &KEY, part) {
        let result = decode(&[part, &signature].concat());
        assert_ne!(result, Err(Refusal::NotSigned));
    }
});
