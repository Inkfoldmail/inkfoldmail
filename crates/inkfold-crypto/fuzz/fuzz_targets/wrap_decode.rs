#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as a stored wrap of the ARK or as a stored key under it. The low half of the first byte chooses which, and
//! the high half is the lowest version.
//!
//! The secrets are the public test ones of `vectors/ark.json`, and the seeds are the stored forms of that file. Nothing
//! else that the fuzzer writes may open. One mode seals the input first, so that something new opens too.

use inkfold_crypto::fields::Budget;
use inkfold_crypto::wrap::{
    ArkToOpen, Error, FactorKind, Key, KeyToOpen, KeyToSeal, KeyType, open_ark, open_key, seal_key,
};
use libfuzzer_sys::fuzz_target;

const ENTROPY: [u8; 32] = [
    0x86, 0xd7, 0x94, 0xcc, 0x2e, 0x2c, 0x63, 0x58, 0x49, 0x16, 0x35, 0xbf, 0x38, 0x99, 0xa9, 0x70,
    0xf4, 0x44, 0x54, 0xe1, 0x65, 0x2d, 0x38, 0x07, 0x79, 0x69, 0xc5, 0x66, 0x88, 0x1b, 0xe9, 0x6d,
];
const ARK: [u8; 32] = [
    0x79, 0xb6, 0xb6, 0x10, 0x1b, 0xb3, 0xc9, 0xc2, 0x0c, 0xe6, 0x1e, 0x01, 0x76, 0xb3, 0xad, 0xdc,
    0xdb, 0x4f, 0xaa, 0xd8, 0x6d, 0xfc, 0x67, 0x70, 0xdf, 0x94, 0x94, 0xab, 0x90, 0x42, 0xc5, 0x16,
];
const ACCOUNT: [u8; 16] = [
    0x19, 0x54, 0x51, 0x80, 0x13, 0x7b, 0x44, 0x6f, 0x90, 0x13, 0x95, 0xba, 0xa4, 0x4b, 0xc2, 0xa9,
];

/// The seeds, each behind the byte that chooses its reader.
const GENUINE: [&[u8]; 6] = [
    include_bytes!("../seeds/ark"),
    include_bytes!("../seeds/openpgp"),
    include_bytes!("../seeds/mek-x25519"),
    include_bytes!("../seeds/mek-x-wing"),
    include_bytes!("../seeds/thread-hmac"),
    include_bytes!("../seeds/aik"),
];

/// Below the length that the smoke test allows an input, so that some are over it.
const BUDGET: Budget = Budget {
    bytes: 8192,
    fields: 5,
};

fn key<'a>(stored: &'a [u8], key_type: KeyType, lowest_key_version: u32) -> KeyToOpen<'a> {
    KeyToOpen {
        stored,
        ark: &ARK,
        ark_version: 1,
        account_uuid: &ACCOUNT,
        key_type,
        lowest_key_version,
    }
}

fuzz_target!(|input: &[u8]| {
    let Some((mode, stored)) = input.split_first() else {
        return;
    };
    let (mode, lowest) = (mode % 16, u32::from(mode / 16));
    let mut left = BUDGET;
    let opened = match mode {
        0 => open_ark(
            &ArkToOpen {
                stored,
                entropy: &ENTROPY,
                account_uuid: &ACCOUNT,
                factor_kind: FactorKind::Recovery,
                factor_id: b"",
                lowest_ark_version: lowest,
            },
            &mut left,
        )
        .map(|opened| assert_eq!(*opened.ark, ARK)),
        1 => open_key(&key(stored, KeyType::Openpgp, lowest), &mut left).map(drop),
        2 => open_key(&key(stored, KeyType::Mek, lowest), &mut left).map(drop),
        3 => open_key(&key(stored, KeyType::ThreadHmac, lowest), &mut left).map(drop),
        4 => open_key(&key(stored, KeyType::Aik, lowest), &mut left).map(drop),
        _ => return round_trip(stored),
    };
    match opened {
        Ok(()) => assert!(
            GENUINE
                .iter()
                .any(|seed| { seed[0] % 16 == mode && seed[1..] == *stored })
        ),
        Err(error) => assert!(matches!(error, Error::Refused | Error::Open)),
    }
    if opened != Err(Error::Refused) {
        assert_eq!(left.bytes, BUDGET.bytes - stored.len());
        assert_eq!(left.fields, 0);
    }
});

fn round_trip(plaintext: &[u8]) {
    let sealed = seal_key(&KeyToSeal {
        ark: &ARK,
        ark_version: 1,
        account_uuid: &ACCOUNT,
        key: Key::Openpgp(plaintext),
        key_version: 1,
    });
    let Ok(stored) = sealed else {
        return assert!(plaintext.is_empty());
    };
    let mut exact = Budget {
        bytes: plaintext.len() + 96,
        fields: 5,
    };
    let opened = open_key(&key(&stored, KeyType::Openpgp, 1), &mut exact).unwrap();
    assert!(matches!(opened.key, Key::Openpgp(key) if *key == *plaintext));
    assert_eq!(
        exact,
        Budget {
            bytes: 0,
            fields: 0
        }
    );
}
