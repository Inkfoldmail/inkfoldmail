#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as a container, opened with a key of each suite.
//!
//! The keys are those of the published HPKE test vectors, and the seeds hold an envelope to each. Nothing
//! the fuzzer writes may open to anything but the plaintext of those two.
//!
//! Then the same bytes as a plaintext, straight into its reader, because nothing gets there through HPKE.

use std::sync::OnceLock;

use inkfold_crypto::hpke::Suite;
use inkfold_envelope::{Budget, Error, Plaintext, PlaintextError, RoutingBytes, open};
use libfuzzer_sys::fuzz_target;

const RFC_9180: &str = include_str!("../../../../vectors/third-party/hpke/rfc9180-A2-1.txt");
const HPKE_PQ_05: &str = include_str!("../../../../vectors/third-party/hpke/hpke-pq-05-A5.txt");

/// Below the length that the smoke test allows an input, so that some are over it.
const BUDGET: Budget = Budget { bytes: 8192 };

fn private_key(file: &str) -> Vec<u8> {
    let hex = file.lines().find_map(|line| line.strip_prefix("skRm: "));
    let hex = hex.unwrap().trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn keys() -> &'static [(Suite, Vec<u8>, [u8; 7], usize); 2] {
    static KEYS: OnceLock<[(Suite, Vec<u8>, [u8; 7], usize); 2]> = OnceLock::new();
    KEYS.get_or_init(|| {
        [
            (
                Suite::X25519,
                private_key(RFC_9180),
                *b"VE\x01\x00\x01\x00\x20",
                32,
            ),
            (
                Suite::XWing,
                private_key(HPKE_PQ_05),
                *b"VE\x01\x00\x02\x04\x60",
                1120,
            ),
        ]
    })
}

fn read_as_a_plaintext(input: &[u8]) {
    let mut left = BUDGET;
    let result = Plaintext::read(input, &mut left);

    let covered = input.len() <= BUDGET.bytes;
    let over_budget = matches!(result, Err(PlaintextError::OverBudget));
    assert_eq!(over_budget, !covered);
    let spent = if covered { input.len() } else { 0 };
    assert_eq!(BUDGET.bytes - left.bytes, spent);

    let Ok(plaintext) = result else { return };
    assert_eq!(written(&plaintext), input);
    let fitted = plaintext.fit();
    let bytes = written(&fitted);
    assert_eq!(Plaintext::read(&bytes, &mut { BUDGET }), Ok(fitted));
}

fn written(plaintext: &Plaintext) -> Vec<u8> {
    let mut out = vec![0; plaintext.size().unwrap()];
    assert_eq!(plaintext.write(&mut out), Ok(out.len()));
    out
}

fuzz_target!(|input: &[u8]| {
    for (suite, key, header, enc_len) in keys() {
        let mut left = BUDGET;
        let result = open(*suite, key, RoutingBytes(b"routing"), input, &mut left);

        let covered = input.len() <= BUDGET.bytes;
        assert_eq!(matches!(result, Err(Error::OverBudget)), !covered);
        let spent = if covered { input.len() } else { 0 };
        assert_eq!(BUDGET.bytes - left.bytes, spent);

        // Only a container with the one valid header and a whole encapsulation gets as far as HPKE.
        let well_formed = covered && input.starts_with(header) && input.len() >= 7 + enc_len;
        let reached_hpke = matches!(result, Ok(_) | Err(Error::Hpke(_)));
        assert_eq!(reached_hpke, well_formed);

        if let Ok(plaintext) = result {
            assert_eq!(*plaintext, *b"plaintext");
        }
    }
    read_as_a_plaintext(input);
});
