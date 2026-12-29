#![forbid(unsafe_code)]
//! Tests 1 to 19 of SCR-047, with the bytes written out here and not taken from the crate.

use inkfold_wire::{Budget, Mailbox, RoutingError, RoutingRecord, SizeBucket};
use proptest::array::uniform16;
use proptest::collection::vec;
use proptest::prelude::*;

const ACCOUNT: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];
const DELIVERY: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];

#[rustfmt::skip]
const RECORD_1: [u8; 39] = [
    0x01,
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0x00,
    0x00, 0x07, 0x8a, 0x20,
    0x02,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];

#[rustfmt::skip]
const RECORD_2: [u8; 39] = [
    0x01,
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0x01,
    0xff, 0xff, 0xff, 0xff,
    0x07,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];

const ERRORS: [RoutingError; 6] = [
    RoutingError::OverBudget,
    RoutingError::CutShort,
    RoutingError::UnknownVersion,
    RoutingError::LeftOver,
    RoutingError::UnknownMailbox,
    RoutingError::UnknownBucket,
];

/// `cfg(test)` is always on here. Clippy allows `unwrap` in a helper only where it sees that.
#[cfg(test)]
fn bucket(number: u8) -> SizeBucket {
    SizeBucket::try_from(number).unwrap()
}

fn record_1() -> RoutingRecord {
    RoutingRecord {
        account_uuid: ACCOUNT,
        mailbox_hint: Mailbox::Inbox,
        received_hour: 494_112,
        size_bucket: bucket(2),
        delivery_id: DELIVERY,
    }
}

fn record_2() -> RoutingRecord {
    RoutingRecord {
        account_uuid: ACCOUNT,
        mailbox_hint: Mailbox::Junk,
        received_hour: 4_294_967_295,
        size_bucket: bucket(7),
        delivery_id: DELIVERY,
    }
}

fn budget(bytes: usize) -> Budget {
    Budget {
        bytes,
        items: 3,
        depth: 5,
    }
}

fn read(input: &[u8]) -> Result<RoutingRecord, RoutingError> {
    RoutingRecord::read(input, &mut budget(1000))
}

/// The result with a budget of `bytes`, and what is left of it.
fn read_within(input: &[u8], bytes: usize) -> (Result<RoutingRecord, RoutingError>, usize) {
    let mut left = budget(bytes);
    let result = RoutingRecord::read(input, &mut left);
    assert_eq!((left.items, left.depth), (3, 5));
    (result, left.bytes)
}

/// Record 1 with other values at some offsets.
fn changed(changes: &[(usize, u8)]) -> [u8; 39] {
    let mut bytes = RECORD_1;
    for (offset, value) in changes {
        bytes[*offset] = *value;
    }
    bytes
}

fn one_more(bytes: &[u8]) -> Vec<u8> {
    [bytes, &[0x00]].concat()
}

#[test]
fn case_1_the_example_records_are_written_as_their_bytes() {
    assert_eq!(record_1().to_bytes(), RECORD_1);
    assert_eq!(record_2().to_bytes(), RECORD_2);
}

#[test]
fn case_2_the_example_records_are_read_field_by_field() {
    let first = read(&RECORD_1).unwrap();
    assert_eq!(first.account_uuid, ACCOUNT);
    assert_eq!(first.mailbox_hint, Mailbox::Inbox);
    assert_eq!(first.received_hour, 494_112);
    assert_eq!(first.size_bucket.number(), 2);
    assert_eq!(first.delivery_id, DELIVERY);

    let second = read(&RECORD_2).unwrap();
    assert_eq!(second.account_uuid, ACCOUNT);
    assert_eq!(second.mailbox_hint, Mailbox::Junk);
    assert_eq!(second.received_hour, 4_294_967_295);
    assert_eq!(second.size_bucket.number(), 7);
    assert_eq!(second.delivery_id, DELIVERY);
}

#[test]
fn case_3_zeros_behind_the_version_are_a_record() {
    let mut zeros = [0x00; 39];
    zeros[0] = 0x01;
    let record = read(&zeros).unwrap();
    assert_eq!(record.account_uuid, [0; 16]);
    assert_eq!(record.mailbox_hint, Mailbox::Inbox);
    assert_eq!(record.received_hour, 0);
    assert_eq!(record.size_bucket.number(), 0);
    assert_eq!(record.delivery_id, [0; 16]);
}

#[test]
fn case_4_each_bucket_is_written_as_its_number_and_read_back() {
    for number in [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07] {
        let record = RoutingRecord {
            size_bucket: bucket(number),
            ..record_1()
        };
        let bytes = record.to_bytes();
        assert_eq!(bytes[22], number);
        assert_eq!(read(&bytes).unwrap().size_bucket, bucket(number));
    }
}

#[test]
fn case_5_a_number_above_7_is_no_bucket() {
    for number in [8, 255] {
        let result = SizeBucket::try_from(number);
        assert_eq!(result, Err(RoutingError::UnknownBucket));
    }
}

#[test]
fn case_6_the_empty_input_is_cut_short() {
    assert_eq!(read(&[]), Err(RoutingError::CutShort));
}

#[test]
fn case_7_a_record_cut_at_any_length_is_cut_short() {
    for length in 1..=38 {
        let result = read(&RECORD_1[..length]);
        assert_eq!(result, Err(RoutingError::CutShort), "{length} bytes");
    }
}

#[test]
fn case_8_bytes_behind_the_record_are_left_over() {
    assert_eq!(read(&one_more(&RECORD_1)), Err(RoutingError::LeftOver));
    let twice = [RECORD_1, RECORD_1].concat();
    assert_eq!(twice.len(), 78);
    assert_eq!(read(&twice), Err(RoutingError::LeftOver));
}

#[test]
fn case_9_another_version_is_unknown_at_any_length() {
    for version in (0x00..=0xff).filter(|version| *version != 0x01) {
        let long = one_more(&changed(&[(0, version)]));
        for length in [1, 38, 39, 40] {
            let result = read(&long[..length]);
            assert_eq!(
                result,
                Err(RoutingError::UnknownVersion),
                "{version}, {length} bytes"
            );
        }
    }
}

#[test]
fn case_10_another_mailbox_is_unknown() {
    for value in 0x02..=0xff {
        let result = read(&changed(&[(17, value)]));
        assert_eq!(result, Err(RoutingError::UnknownMailbox), "{value}");
    }
}

#[test]
fn case_11_another_bucket_is_unknown() {
    for value in 0x08..=0xff {
        let result = read(&changed(&[(22, value)]));
        assert_eq!(result, Err(RoutingError::UnknownBucket), "{value}");
    }
}

#[test]
fn case_12_of_two_faults_the_first_in_the_order_is_named() {
    let mailbox = changed(&[(17, 0x02)]);
    let bucket = changed(&[(22, 0x08)]);
    let both = changed(&[(17, 0x02), (22, 0x08)]);
    assert_eq!(read(&both), Err(RoutingError::UnknownMailbox));
    assert_eq!(read(&one_more(&mailbox)), Err(RoutingError::LeftOver));
    assert_eq!(read(&mailbox[..38]), Err(RoutingError::CutShort));
    assert_eq!(read(&one_more(&bucket)), Err(RoutingError::LeftOver));
    assert_eq!(read(&bucket[..38]), Err(RoutingError::CutShort));
}

#[test]
fn case_13_each_byte_changed_to_each_other_value() {
    let (mut inputs, mut accepted) = (0, 0);
    let mut refused = [0; 39];
    for offset in 0..39 {
        for value in (0x00..=0xff).filter(|value| *value != RECORD_1[offset]) {
            inputs += 1;
            let bytes = changed(&[(offset, value)]);
            match read(&bytes) {
                Ok(record) => {
                    accepted += 1;
                    assert_eq!(record.to_bytes(), bytes);
                    assert_ne!(record.to_bytes(), RECORD_1);
                }
                Err(_) => refused[offset] += 1,
            }
        }
    }
    let mut expected = [0; 39];
    expected[0] = 255;
    expected[17] = 254;
    expected[22] = 248;
    assert_eq!(refused, expected);
    assert_eq!(refused.iter().sum::<i32>(), 757);
    assert_eq!((inputs, accepted), (9_945, 9_188));
}

#[test]
fn inv_5_case_14_the_budget_covers_the_record_or_nothing_is_taken() {
    assert_eq!(read_within(&RECORD_1, 39), (Ok(record_1()), 0));
    assert_eq!(
        read_within(&RECORD_1, 38),
        (Err(RoutingError::OverBudget), 38)
    );
}

#[test]
fn inv_5_case_15_the_budget_comes_first_and_a_refusal_has_spent_it() {
    let version_2 = changed(&[(0, 0x02)]);
    assert_eq!(
        read_within(&version_2, 38),
        (Err(RoutingError::OverBudget), 38)
    );
    assert_eq!(
        read_within(&version_2, 40),
        (Err(RoutingError::UnknownVersion), 1)
    );
    assert_eq!(
        read_within(&one_more(&RECORD_1), 39),
        (Err(RoutingError::OverBudget), 39)
    );
}

#[test]
fn inv_5_case_16_items_and_depth_play_no_part() {
    let inputs = [
        RECORD_1.to_vec(),
        RECORD_2.to_vec(),
        vec![],
        RECORD_1[..38].to_vec(),
        one_more(&RECORD_1),
        changed(&[(0, 0x02)]).to_vec(),
        changed(&[(17, 0x02)]).to_vec(),
        changed(&[(22, 0x08)]).to_vec(),
    ];
    for input in inputs {
        for bytes in [38, 100] {
            let mut left = Budget {
                bytes,
                items: 0,
                depth: 0,
            };
            let result = RoutingRecord::read(&input, &mut left);
            assert_eq!((result, left.bytes), read_within(&input, bytes));
            assert_eq!((left.items, left.depth), (0, 0));
        }
    }
}

#[test]
fn inv_7_case_17_no_text_shows_an_id_or_the_hour() {
    assert_eq!(format!("{:?}", record_1()), "RoutingRecord { .. }");
    assert_eq!(format!("{:#?}", record_1()), "RoutingRecord { .. }");

    let mut seen = Vec::new();
    for error in ERRORS {
        for text in [format!("{error:?}"), error.to_string()] {
            assert_ne!(text, "");
            // Every decimal number has a digit, and so has every byte of the two ids in hexadecimal but six.
            assert!(!text.contains(|c: char| c.is_ascii_digit()), "{text}");
            for byte in ["aa", "ab", "ac", "ad", "ae", "af"] {
                assert!(!text.to_lowercase().contains(byte), "{text}: {byte}");
            }
            assert!(!seen.contains(&text), "{text}: twice");
            seen.push(text);
        }
    }
}

proptest! {
    #[test]
    fn case_18_what_is_written_reads_back_the_same(
        account_uuid in uniform16(any::<u8>()),
        delivery_id in uniform16(any::<u8>()),
        received_hour in any::<u32>(),
        mailbox_hint in prop_oneof![Just(Mailbox::Inbox), Just(Mailbox::Junk)],
        number in 0_u8..=7,
    ) {
        let record = RoutingRecord {
            account_uuid,
            mailbox_hint,
            received_hour,
            size_bucket: bucket(number),
            delivery_id,
        };
        let bytes = record.to_bytes();
        prop_assert_eq!(bytes.len(), 39);
        prop_assert_eq!(read(&bytes), Ok(record));
    }

    #[test]
    fn inv_5_case_19_any_bytes_are_refused_or_encode_to_themselves(
        mut bytes in vec(any::<u8>(), 0..=100),
        version_1 in any::<bool>(),
    ) {
        if version_1 && let Some(first) = bytes.first_mut() {
            *first = 0x01;
        }
        if let Ok(record) = read(&bytes) {
            prop_assert_eq!(record.to_bytes().to_vec(), bytes);
        }
    }
}

/// The seeds of the fuzz target are the inputs that case 20 names.
#[test]
fn case_20_the_seeds_are_the_named_inputs() {
    assert_eq!(include_bytes!("../fuzz/seeds/routing.record-1"), &RECORD_1);
    assert_eq!(include_bytes!("../fuzz/seeds/routing.record-2"), &RECORD_2);
    assert_eq!(
        include_bytes!("../fuzz/seeds/routing.cut-to-38"),
        &RECORD_1[..38]
    );
    assert_eq!(
        include_bytes!("../fuzz/seeds/routing.one-byte-more"),
        one_more(&RECORD_1).as_slice()
    );
}
