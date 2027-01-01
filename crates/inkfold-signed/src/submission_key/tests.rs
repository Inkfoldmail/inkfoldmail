//! Test values only (SCR-149, section 4, from SCR-108). Never use them for anything else.

use sha2::{Digest, Sha256};

use super::*;
use crate::ed25519::SigningKey;
use crate::fields::Value;
use crate::labels::{
    ARK_KEY, ARK_WRAP, CONFIG, DEVICE_LIST, DIR_HMAC, DIRECTORY, EDGE_SEAL_SIG, ENROLMENT_BINDING,
    INSTALL_DESCRIPTOR, KEYBUNDLE, LINK_APPROVAL, LINK_CODE, LINK_COMMIT, LINK_HANDOVER_SIG, Label,
};

const HPKE: &str = include_str!("../../../../vectors/third-party/hpke/hpke-pq-05-A5.txt");

const SEED: [u8; 32] = [5; 32];
const OTHER_SEED: [u8; 32] = [6; 32];
const NOT_BEFORE: u64 = 1_798_502_400;
const INSTALL: [u8; 16] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn pk_rm() -> Vec<u8> {
    let line = HPKE.lines().find_map(|line| line.strip_prefix("pkRm: "));
    unhex(line.unwrap().trim())
}

/// A record before it is written: by default that of the example.
struct Made {
    label: Label,
    suite: Vec<u8>,
    key: Vec<u8>,
    not_before: u64,
    not_after: u64,
    seal_epoch: u32,
    install: Vec<u8>,
    seed: [u8; 32],
    /// `not_after` in 4 bytes and `seal_epoch` in 8: the same total.
    widths_swapped: bool,
}

impl Made {
    fn new() -> Self {
        Self {
            label: SUBMISSION_KEY_SIG,
            suite: vec![0, 2],
            key: pk_rm(),
            not_before: NOT_BEFORE,
            not_after: NOT_BEFORE + 691_200,
            seal_epoch: 1,
            install: INSTALL.to_vec(),
            seed: SEED,
            widths_swapped: false,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let public = [Value::Bytes(&self.suite), Value::Bytes(&self.key)];
        let (not_after, seal_epoch) = if self.widths_swapped {
            let not_after = u32::try_from(self.not_after).unwrap();
            (Value::U32(not_after), Value::U64(self.seal_epoch.into()))
        } else {
            (Value::U64(self.not_after), Value::U32(self.seal_epoch))
        };
        let mut record = Vec::new();
        fields::write(
            self.label,
            &[
                Value::Structure(&public),
                Value::U64(self.not_before),
                not_after,
                seal_epoch,
                Value::Bytes(&self.install),
            ],
            &mut record,
        );
        let signature = ed25519::sign(self.label, &SigningKey::from_seed(&self.seed), &record);
        record.extend_from_slice(&signature.unwrap());
        record
    }
}

fn public(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_seed(seed).public_half()
}

/// Epoch 1 has [`SEED`] and epoch 2 [`OTHER_SEED`].
fn two_keys() -> SealKeys {
    SealKeys::new(&[(1, public(&SEED)), (2, public(&OTHER_SEED))]).unwrap()
}

fn read_of(record: &[u8]) -> Result<(), Refusal> {
    read(&two_keys(), &INSTALL, record, &mut BUDGET.clone()).map(drop)
}

#[test]
fn the_example_of_the_request_has_its_bytes_its_id_and_its_end() {
    assert_eq!(
        public(&SEED)[..],
        unhex("6e7a1cdd29b0b78fd13af4c5598feff4ef2a97166e3ca6f2e4fbfccd80505bf1")
    );
    let record = Made::new().bytes();
    // The table of SCR-149, by offset.
    assert_eq!(record.len(), LEN);
    assert_eq!(&record[..33], b"inkfoldmail/v1/sig/submission-key");
    assert_eq!(record[33..41], 1_234_u64.to_be_bytes());
    assert_eq!(record[41..49], 2_u64.to_be_bytes());
    assert_eq!(record[49..51], [0, 2]);
    assert_eq!(record[51..59], 1_216_u64.to_be_bytes());
    assert_eq!(record[59..1_275], pk_rm());
    assert_eq!(record[1_283..1_291], NOT_BEFORE.to_be_bytes());
    assert_eq!(record[1_299..1_307], 1_799_193_600_u64.to_be_bytes());
    assert_eq!(record[1_315..1_319], 1_u32.to_be_bytes());
    assert_eq!(record[1_327..1_343], INSTALL);
    assert_eq!(
        Sha256::digest(&record)[..],
        unhex("2e121f3c552c2689e70852a926e8cf19b501255a1a5ae0f8bde066685b737e0e")
    );

    let seal = SealKeys::new(&[(1, public(&SEED))]).unwrap();
    let key = read(&seal, &INSTALL, &record, &mut BUDGET.clone())
        .ok()
        .unwrap();
    assert_eq!(
        key.key_id[..],
        unhex("ad42b3d8669605eb351273b945e2f4bfe62986517b411e606c225d96d4de9099")
    );
    assert_eq!(key.ends, 1_800_316_800);
}

#[test]
fn no_field_is_used_before_the_signature_holds() {
    let record = Made::new().bytes();
    assert_eq!(read_of(&record), Ok(()));
    for at in 0..record.len() {
        let mut changed = record.clone();
        changed[at] ^= 1;
        assert_eq!(read_of(&changed), Err(Refusal::NotSigned), "offset {at}");
    }
}

#[test]
fn a_record_has_1407_bytes_and_no_other_number() {
    let record = Made::new().bytes();
    let longer = [&record[..], &[0]].concat();
    // The length is judged before the budget.
    let mut nothing = Budget {
        bytes: 0,
        fields: 0,
    };
    for wrong in [&record[..1_406], &longer[..], &[]] {
        let refused = read(&two_keys(), &INSTALL, wrong, &mut nothing).err();
        assert_eq!(refused, Some(Refusal::WrongLength));
    }
}

#[test]
fn inv_5_a_budget_one_short_reads_nothing_and_is_not_taken() {
    let record = Made::new().bytes();
    for short in [
        Budget {
            bytes: 1_342,
            fields: 7,
        },
        Budget {
            bytes: 1_343,
            fields: 6,
        },
    ] {
        let mut budget = short.clone();
        let refused = read(&two_keys(), &INSTALL, &record, &mut budget).err();
        assert_eq!(refused, Some(Refusal::OverBudget));
        assert_eq!(budget, short);
    }
    let mut budget = Budget {
        bytes: 1_344,
        fields: 9,
    };
    assert!(read(&two_keys(), &INSTALL, &record, &mut budget).is_ok());
    assert_eq!(
        budget,
        Budget {
            bytes: 1,
            fields: 2
        }
    );
}

#[test]
fn the_key_that_signed_is_that_of_the_epoch_named() {
    let older = Made::new();
    let newer = Made {
        seal_epoch: 2,
        seed: OTHER_SEED,
        ..Made::new()
    };
    assert_eq!(read_of(&older.bytes()), Ok(()));
    assert_eq!(read_of(&newer.bytes()), Ok(()));
    for (seal_epoch, seed) in [(1, OTHER_SEED), (2, SEED), (0, SEED), (3, SEED)] {
        let made = Made {
            seal_epoch,
            seed,
            ..Made::new()
        };
        assert_eq!(
            read_of(&made.bytes()),
            Err(Refusal::Malformed),
            "epoch {seal_epoch}"
        );
    }
    let unlisted = Made {
        seed: [7; 32],
        ..Made::new()
    };
    assert_eq!(read_of(&unlisted.bytes()), Err(Refusal::NotSigned));
    let no_key = SealKeys::new(&[]).unwrap();
    let refused = read(&no_key, &INSTALL, &older.bytes(), &mut BUDGET.clone()).err();
    assert_eq!(refused, Some(Refusal::NotSigned));
}

#[test]
fn a_signed_record_that_says_what_none_may_is_refused() {
    let mut other_install = INSTALL;
    other_install[15] ^= 1;
    let made = Made {
        install: other_install.to_vec(),
        ..Made::new()
    };
    assert_eq!(read_of(&made.bytes()), Err(Refusal::OtherInstall));

    let malformed = [
        Made {
            suite: vec![0, 1],
            ..Made::new()
        },
        Made {
            not_after: NOT_BEFORE + 691_199,
            ..Made::new()
        },
        Made {
            not_after: NOT_BEFORE + 691_201,
            ..Made::new()
        },
        // Both sums overflow. The `not_after` is the one that a sum that wraps round would accept.
        Made {
            not_before: u64::MAX,
            not_after: 691_199,
            ..Made::new()
        },
        // 1,407 bytes, with a byte of the key moved to the install id.
        Made {
            key: pk_rm()[..1_215].to_vec(),
            install: [&INSTALL[..], &[0]].concat(),
            ..Made::new()
        },
    ];
    for (at, made) in malformed.iter().enumerate() {
        let record = made.bytes();
        assert_eq!(record.len(), LEN);
        assert_eq!(read_of(&record), Err(Refusal::Malformed), "case {at}");
    }
}

/// `not_after` fits and the end does not: an end that wraps or stops at the top would be taken.
#[test]
fn an_end_that_no_u64_holds_is_refused() {
    let made = Made {
        not_before: u64::MAX - 691_200,
        not_after: u64::MAX,
        ..Made::new()
    };
    assert_eq!(read_of(&made.bytes()), Err(Refusal::Malformed));
}

#[test]
fn a_width_is_that_of_its_field_and_not_what_the_total_leaves() {
    let pk = pk_rm();
    let moved = Made {
        suite: [&[0, 2], &pk[..1]].concat(),
        key: pk[1..].to_vec(),
        ..Made::new()
    };
    let swapped = Made {
        widths_swapped: true,
        ..Made::new()
    };
    for made in [moved, swapped] {
        let record = made.bytes();
        assert_eq!(record.len(), LEN);
        assert_eq!(read_of(&record), Err(Refusal::Malformed));
    }
}

#[test]
fn an_epoch_of_0_never_passes() {
    for seed in [SEED, OTHER_SEED] {
        let made = Made {
            seal_epoch: 0,
            seed,
            ..Made::new()
        };
        assert_eq!(read_of(&made.bytes()), Err(Refusal::Malformed));
    }
}

#[test]
fn the_example_holds_under_no_other_label_of_the_registry() {
    let record = Made::new().bytes();
    let (message, signature) = record.split_last_chunk::<SIGNATURE_LEN>().unwrap();
    let seal = public(&SEED);
    assert_eq!(
        ed25519::verify(SUBMISSION_KEY_SIG, &seal, message, signature),
        Ok(())
    );
    let behind = &message[SUBMISSION_KEY_SIG.as_bytes().len()..];
    for label in [
        ARK_WRAP,
        ARK_KEY,
        KEYBUNDLE,
        DEVICE_LIST,
        EDGE_SEAL_SIG,
        DIRECTORY,
        DIR_HMAC,
        CONFIG,
        ENROLMENT_BINDING,
        INSTALL_DESCRIPTOR,
        LINK_COMMIT,
        LINK_CODE,
        LINK_HANDOVER_SIG,
        LINK_APPROVAL,
    ] {
        let relabelled = [label.as_bytes(), behind].concat();
        for bytes in [message, &relabelled[..]] {
            assert!(ed25519::verify(label, &seal, bytes, signature).is_err());
        }
    }
}

/// A seal key signs this one rightly, under its own label, and it has the length of a key record.
#[test]
fn a_signed_part_under_the_label_of_the_edge_seal_is_not_signed() {
    let made = Made {
        label: EDGE_SEAL_SIG,
        key: [pk_rm(), vec![0; 5]].concat(),
        ..Made::new()
    };
    let record = made.bytes();
    assert_eq!(record.len(), LEN);
    assert_eq!(read_of(&record), Err(Refusal::NotSigned));
}

#[test]
fn the_last_end_that_a_u64_holds_is_read() {
    let not_before = u64::MAX - 1_814_400;
    let made = Made {
        not_before,
        not_after: not_before + 691_200,
        ..Made::new()
    };
    let key = read(&two_keys(), &INSTALL, &made.bytes(), &mut BUDGET.clone())
        .ok()
        .unwrap();
    assert_eq!(key.ends, u64::MAX);
}

/// SCR-149, open question 13: the label keeps the signature of another object out.
#[test]
fn a_signature_made_under_another_label_never_holds() {
    let record = Made::new().bytes();
    let other = Made {
        label: DIRECTORY,
        ..Made::new()
    }
    .bytes();
    let signed = record.len() - SIGNATURE_LEN;
    // The same five fields behind both labels.
    assert_eq!(
        record[33..signed],
        other[DIRECTORY.as_bytes().len()..other.len() - SIGNATURE_LEN]
    );
    let grafted = [&record[..signed], &other[other.len() - SIGNATURE_LEN..]].concat();
    assert_eq!(read_of(&grafted), Err(Refusal::NotSigned));
}

#[test]
fn every_refusal_says_something_of_its_own() {
    let all = [
        Refusal::OverBudget,
        Refusal::WrongLength,
        Refusal::NotSigned,
        Refusal::Malformed,
        Refusal::OtherInstall,
    ];
    let said: std::collections::BTreeSet<_> = all.iter().map(ToString::to_string).collect();
    assert_eq!(said.len(), all.len());
    assert!(said.iter().all(|words| words.contains("key")));
}

/// SCR-149, ruling 1: the strict check. Under a check that is not strict, the point of order 1 as a seal key
/// "signs" every message with an `R` of order 1 and an `S` of 0.
#[test]
fn a_seal_key_of_small_order_signs_nothing() {
    let mut neutral = [0; 32];
    neutral[0] = 1;
    let seal = SealKeys::new(&[(1, neutral)]).unwrap();
    let mut record = Made::new().bytes();
    let at = record.len() - SIGNATURE_LEN;
    record[at..].fill(0);
    record[at] = 1;
    let refused = read(&seal, &INSTALL, &record, &mut BUDGET.clone()).err();
    assert_eq!(refused, Some(Refusal::NotSigned));
}

#[test]
fn inv_5_the_budget_is_judged_before_the_signature_and_a_refused_record_has_used_it() {
    let mut unsigned = Made::new().bytes();
    unsigned[1_406] ^= 1;
    let short = Budget {
        bytes: 1_342,
        fields: 7,
    };
    let mut budget = short.clone();
    let refused = read(&two_keys(), &INSTALL, &unsigned, &mut budget).err();
    assert_eq!(refused, Some(Refusal::OverBudget));
    assert_eq!(budget, short);

    let other_install = Made {
        install: vec![0; 16],
        ..Made::new()
    }
    .bytes();
    for refused in [unsigned, other_install] {
        let mut budget = Budget {
            bytes: 1_344,
            fields: 9,
        };
        assert!(read(&two_keys(), &INSTALL, &refused, &mut budget).is_err());
        assert_eq!(
            budget,
            Budget {
                bytes: 1,
                fields: 2
            }
        );
    }
}

#[test]
fn the_first_rule_that_fails_decides() {
    let content_and_install = Made {
        suite: vec![0, 1],
        install: vec![0; 16],
        ..Made::new()
    };
    assert_eq!(
        read_of(&content_and_install.bytes()),
        Err(Refusal::Malformed)
    );
    let install_and_end = Made {
        not_before: u64::MAX - 691_200,
        not_after: u64::MAX,
        install: vec![0; 16],
        ..Made::new()
    };
    assert_eq!(
        read_of(&install_and_end.bytes()),
        Err(Refusal::OtherInstall)
    );
    // A sum that wraps round would take this `not_after` and go on to the install.
    let wrapped_and_install = Made {
        not_before: u64::MAX,
        not_after: 691_199,
        install: vec![0; 16],
        ..Made::new()
    };
    assert_eq!(
        read_of(&wrapped_and_install.bytes()),
        Err(Refusal::Malformed)
    );
}

#[test]
fn an_install_that_differs_in_one_byte_is_another() {
    for at in 0..INSTALL.len() {
        let mut install = INSTALL;
        install[at] ^= 0x80;
        let made = Made {
            install: install.to_vec(),
            ..Made::new()
        };
        assert_eq!(
            read_of(&made.bytes()),
            Err(Refusal::OtherInstall),
            "byte {at}"
        );
    }
}

#[test]
fn a_suite_with_another_first_byte_is_refused() {
    let made = Made {
        suite: vec![1, 2],
        ..Made::new()
    };
    assert_eq!(read_of(&made.bytes()), Err(Refusal::Malformed));
}
