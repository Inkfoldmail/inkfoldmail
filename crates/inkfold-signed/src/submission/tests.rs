use sha2::{Digest, Sha256};

use super::*;
use crate::labels::{DEVICE_LIST, KEYBUNDLE, Label};
use crate::seal::SealKeys;
use crate::submission_key;

const ACCOUNT: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];
const DEVICE: [u8; 16] = [
    32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
];
const SUBMISSION: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const INSTALL: [u8; 16] = [
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
];

fn hex(text: &str) -> Vec<u8> {
    let text: String = text.split_ascii_whitespace().collect();
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn example() -> Statement<'static> {
    Statement {
        account_uuid: &ACCOUNT,
        device_id: &DEVICE,
        submission_id: &SUBMISSION,
        key_id: b"\xad\x42\xb3\xd8\x66\x96\x05\xeb\x35\x12\x73\xb9\x45\xe2\xf4\xbf\xe6\x29\x86\x51\x7b\x41\x1e\x60\x6c\x22\x5d\x96\xd4\xde\x90\x99",
        hold_until: 0,
        envelope_from: Some("anna@example.org"),
        recipients: vec!["ben@example.net"],
        message_hash: b"\xf1\x8b\xc0\x46\xbe\x3b\x59\x8e\xad\xa7\xaa\xe1\x4d\x72\x9f\xd5\xe2\xce\x21\xc5\x96\x58\xe9\x8d\x8f\xdd\x19\x1c\x92\x10\xfc\x3d",
        needs_smtputf8: false,
        install_id: &INSTALL,
    }
}

fn key() -> SigningKey {
    SigningKey::from_seed(&[6; 32])
}

fn verified<'a>(input: &'a [u8], budget: &mut Budget) -> Result<Statement<'a>, Refusal> {
    let public = key().public_half();
    read(
        input,
        &Devices {
            current: &[Device {
                id: &DEVICE,
                public: &public,
            }],
            revoked: &[],
        },
        budget,
    )
}

fn signed(label: Label, key: &SigningKey, values: &[Value<'_>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    fields::write(label, values, &mut bytes);
    bytes.extend(ed25519::sign(label, key, &bytes).unwrap());
    bytes
}

fn framed(
    from: &[u8],
    recipients: &[Value<'_>],
    flag: &[u8],
    account: &[u8],
    device: &[u8],
) -> Vec<u8> {
    let data = example();
    signed(
        SUBMISSION_SIG,
        &key(),
        &[
            Value::Bytes(account),
            Value::Bytes(device),
            Value::Id(data.submission_id),
            Value::Bytes(data.key_id),
            Value::U64(data.hold_until),
            Value::Bytes(from),
            Value::List(recipients),
            Value::Bytes(data.message_hash),
            Value::Bytes(flag),
            Value::Id(data.install_id),
        ],
    )
}

#[test]
fn the_example_from_scr_108_matches_both_ways() {
    let data = example();
    let frame = write(&data, &key()).unwrap();
    let expect = hex("
        696e6b666f6c646d61696c2f76312f7369672f7375626d697373696f6e
        0000000000000010 a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
        0000000000000010 202122232425262728292a2b2c2d2e2f
        0000000000000010 000102030405060708090a0b0c0d0e0f
        0000000000000020 ad42b3d8669605eb351273b945e2f4bfe62986517b411e606c225d96d4de9099
        0000000000000008 0000000000000000
        0000000000000010 616e6e61406578616d706c652e6f7267
        0000000000000017 000000000000000f 62656e406578616d706c652e6e6574
        0000000000000020 f18bc046be3b598eada7aae14d729fd5e2ce21c59658e98d8fdd191c9210fc3d
        0000000000000001 00
        0000000000000010 101112131415161718191a1b1c1d1e1f");
    assert_eq!(frame.len(), 349);
    assert_eq!(frame[..285], expect);
    assert_eq!(
        Sha256::digest(&frame).as_slice(),
        hex("452936a5affa4cf1f0641b9084478fed1e7f36e1281c5e1565e6169985585db5")
    );
    let mut budget = Budget {
        bytes: frame.len(),
        fields: 11,
    };
    assert!(verified(&frame, &mut budget).unwrap() == data);
    assert_eq!(
        budget,
        Budget {
            bytes: 0,
            fields: 0
        }
    );
}

#[test]
fn maximum_statement_and_recipient_limits() {
    let addresses: Vec<_> = (0..100)
        .map(|at| format!("{at:02}{}", "x".repeat(252)))
        .collect();
    let mut data = example();
    let from = "a".repeat(254);
    data.envelope_from = Some(&from);
    data.recipients = addresses.iter().rev().map(String::as_str).collect();
    let frame = write(&data, &key()).unwrap();
    assert_eq!(frame.len(), MAX_LEN);
    assert_eq!(frame.len() - SIGNATURE_LEN, MAX_SIGNED);
    let mut budget = BUDGET;
    assert!(verified(&frame, &mut budget).unwrap() == data);
    assert_eq!(
        budget,
        Budget {
            bytes: 0,
            fields: 0
        }
    );
    for mut budget in [
        Budget {
            bytes: MAX_LEN - 1,
            ..BUDGET
        },
        Budget {
            fields: 109,
            ..BUDGET
        },
    ] {
        assert_eq!(
            verified(&frame, &mut budget).err(),
            Some(Refusal::Structure(fields::Refusal::OverBudget))
        );
    }
    for recipients in [vec![], vec![""], vec!["dup", "dup"], vec!["x"; 101]] {
        data.recipients = recipients;
        assert!(matches!(write(&data, &key()), Err(Refusal::Semantic(_))));
    }
    let too_long = "a".repeat(255);
    data.recipients = vec![&too_long];
    assert!(matches!(
        write(&data, &key()),
        Err(Refusal::Semantic(fields::Refusal::WrongWidth))
    ));
    let over_count = framed(
        b"sender",
        &(0..101).map(|_| Value::Text("a")).collect::<Vec<_>>(),
        &[0],
        &ACCOUNT,
        &DEVICE,
    );
    let mut big = Budget {
        bytes: usize::MAX,
        fields: usize::MAX,
    };
    assert_eq!(
        verified(&over_count, &mut big).err(),
        Some(Refusal::Structure(fields::Refusal::OverBudget))
    );
    let too_big = [frame, vec![0]].concat();
    assert_eq!(verified(&too_big, &mut big).err(), Some(Refusal::Length));
}

#[test]
fn scan_and_signature_precede_semantics() {
    let empty_view = Devices {
        current: &[],
        revoked: &[],
    };
    let recipients = [Value::Bytes(b"valid")];
    let original = framed(b"sender", &recipients, &[3], &ACCOUNT, &DEVICE);
    assert_eq!(
        verified(&original, &mut BUDGET.clone()).err(),
        Some(Refusal::Semantic(fields::Refusal::UnknownValue))
    );
    assert_eq!(
        read(&original, &empty_view, &mut BUDGET.clone()).err(),
        Some(Refusal::UnknownDevice)
    );
    let mut bad = original.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(
        verified(&bad, &mut BUDGET.clone()).err(),
        Some(Refusal::NotSigned)
    );
    let mut malformed = bad;
    let label_len = SUBMISSION_SIG.as_bytes().len();
    malformed[label_len..label_len + 8].copy_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(
        read(&malformed, &empty_view, &mut BUDGET.clone()).err(),
        Some(Refusal::Structure(fields::Refusal::PastEnd))
    );
    let bad_device = framed(b"sender", &recipients, &[0], &ACCOUNT, &DEVICE[..15]);
    assert_eq!(
        read(&bad_device, &empty_view, &mut BUDGET.clone()).err(),
        Some(Refusal::Structure(fields::Refusal::WrongWidth))
    );
    let bad_account = framed(b"sender", &recipients, &[0], &ACCOUNT[..15], &DEVICE);
    assert_eq!(
        verified(&bad_account, &mut BUDGET.clone()).err(),
        Some(Refusal::Semantic(fields::Refusal::WrongWidth))
    );
    let mut trailing = original;
    trailing.insert(trailing.len() - SIGNATURE_LEN, 0);
    assert_eq!(
        read(&trailing, &empty_view, &mut BUDGET.clone()).err(),
        Some(Refusal::Structure(fields::Refusal::LeftOver))
    );
}

#[test]
fn verified_sender_flags_and_recipients_retain_their_meaning() {
    let recipients = [Value::Text("Z"), Value::Text("z"), Value::Text("A")];
    let frame = framed(b"", &recipients, &[1], &ACCOUNT, &DEVICE);
    let result = verified(&frame, &mut BUDGET.clone()).unwrap();
    assert_eq!(result.envelope_from, None);
    assert!(result.needs_smtputf8);
    assert_eq!(result.account_uuid, &ACCOUNT);
    assert_eq!(result.recipients, ["Z", "z", "A"]);
    for invalid in [&b""[..], b"\x00\x01"] {
        let frame = framed(b"sender", &recipients, invalid, &ACCOUNT, &DEVICE);
        assert_eq!(
            verified(&frame, &mut BUDGET.clone()).err(),
            Some(Refusal::Semantic(fields::Refusal::WrongWidth))
        );
    }
    let too_long = "a".repeat(255);
    for (addresses, failure) in [
        (vec![Value::Bytes(b"\xff")], fields::Refusal::NotUtf8),
        (
            vec![Value::Text("a"), Value::Text("a")],
            fields::Refusal::UnknownValue,
        ),
        (vec![], fields::Refusal::UnknownValue),
        (vec![Value::Text("")], fields::Refusal::WrongWidth),
        (vec![Value::Text(&too_long)], fields::Refusal::WrongWidth),
    ] {
        let frame = framed(b"sender", &addresses, &[0], &ACCOUNT, &DEVICE);
        assert_eq!(
            verified(&frame, &mut BUDGET.clone()).err(),
            Some(Refusal::Semantic(failure))
        );
    }
    let frame = framed(b"\xff", &recipients, &[0], &ACCOUNT, &DEVICE);
    assert_eq!(
        verified(&frame, &mut BUDGET.clone()).err(),
        Some(Refusal::Semantic(fields::Refusal::NotUtf8))
    );
    // Holds are absolute data. The library has no clock.
    for hold in [0, 123, u64::MAX] {
        let mut data = example();
        data.hold_until = hold;
        let frame = write(&data, &key()).unwrap();
        assert_eq!(
            verified(&frame, &mut BUDGET.clone()).unwrap().hold_until,
            hold
        );
    }
}

#[test]
fn bounded_device_view_produces_only_fixed_refusals() {
    let frame = write(&example(), &key()).unwrap();
    assert_eq!(
        read(
            &frame,
            &Devices {
                current: &[],
                revoked: &[DEVICE]
            },
            &mut BUDGET.clone()
        )
        .err(),
        Some(Refusal::RevokedDevice),
    );
    assert_eq!(
        read(
            &frame,
            &Devices {
                current: &[],
                revoked: &[[0; 16]; 257]
            },
            &mut BUDGET.clone()
        )
        .err(),
        Some(Refusal::DeviceView),
    );
    let public = key().public_half();
    let current: Vec<_> = (0..17)
        .map(|_| Device {
            id: &DEVICE,
            public: &public,
        })
        .collect();
    assert_eq!(
        read(
            &frame,
            &Devices {
                current: &current,
                revoked: &[]
            },
            &mut BUDGET.clone()
        )
        .err(),
        Some(Refusal::DeviceView),
    );
}

#[test]
fn sibling_labels_are_refused_even_at_the_record_length() {
    let key = key();
    let public = key.public_half();
    let seal = SealKeys::new(&[(1, public)]).unwrap();
    let pin = b"\x00\x02";
    let record_key = [7; 1216];
    let record = signed(
        SUBMISSION_KEY_SIG,
        &key,
        &[
            Value::Structure(&[Value::Bytes(pin), Value::Bytes(&record_key)]),
            Value::U64(0),
            Value::U64(691_200),
            Value::U32(1),
            Value::Id(&INSTALL),
        ],
    );
    assert_eq!(record.len(), submission_key::LEN);
    assert!(
        submission_key::read(
            &seal,
            &INSTALL,
            &record,
            &mut submission_key::BUDGET.clone()
        )
        .is_ok()
    );
    assert_eq!(
        verified(&record, &mut BUDGET.clone()).err(),
        Some(Refusal::Structure(fields::Refusal::WrongLabel))
    );

    let addresses: Vec<_> = (0..4)
        .map(|at| format!("{at}{}", "x".repeat(253)))
        .collect();
    let mut data = example();
    data.recipients.extend(addresses.iter().map(String::as_str));
    data.recipients.push("zz");
    let statement = write(&data, &key).unwrap();
    assert_eq!(statement.len(), submission_key::LEN);
    assert_eq!(
        submission_key::read(
            &seal,
            &INSTALL,
            &statement,
            &mut submission_key::BUDGET.clone()
        )
        .err(),
        Some(submission_key::Refusal::NotSigned)
    );
    for label in [DEVICE_LIST, KEYBUNDLE] {
        let bytes = signed(label, &key, &[Value::Bytes(&ACCOUNT)]);
        assert_eq!(
            verified(&bytes, &mut BUDGET.clone()).err(),
            Some(Refusal::Structure(fields::Refusal::WrongLabel))
        );
    }
}
