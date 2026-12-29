//! INV-5, the largest size, and which of two faults is named.

use inkfold_keybundle::{BUDGET, Budget, ReadBundle, ReadError, Reader};

use crate::support::{example, pin_1, read, said, with_field};

/// What the reader says of these bytes, and what it leaves of the budget.
fn read_with(bytes: &[u8], budget: (usize, usize)) -> (Option<ReadError>, (usize, usize)) {
    let mut left = Budget {
        bytes: budget.0,
        fields: budget.1,
    };
    let refusal = Reader.read(&pin_1(), bytes, &mut left).err();
    (refusal, (left.bytes, left.fields))
}

fn with_wrong_signature(mut bytes: Vec<u8>) -> Vec<u8> {
    *bytes.last_mut().unwrap() ^= 1;
    bytes
}

fn with_wrong_label(mut bytes: Vec<u8>) -> Vec<u8> {
    bytes[0] ^= 1;
    bytes
}

#[test]
fn inv_5_the_reader_charges_the_whole_bundle_and_ten_fields_once() {
    let example = example();
    let over = Some(ReadError::OverBudget);
    assert_eq!(read_with(&example, (291, 10)), (None, (0, 0)));
    assert_eq!(read_with(&example, (290, 10)), (over, (290, 10)));
    assert_eq!(read_with(&example, (291, 9)), (over, (291, 9)));
    // A later refusal gives nothing back.
    assert_eq!(
        read_with(&with_wrong_label(example.clone()), (300, 12)),
        (Some(ReadError::Malformed), (9, 2))
    );
    assert_eq!(
        read_with(&with_wrong_signature(example), (300, 12)),
        (Some(ReadError::NotSigned), (9, 2))
    );
}

#[test]
fn a_bundle_of_16_384_bytes_is_the_largest() {
    assert_eq!((BUDGET.bytes, BUDGET.fields), (16_384, 10));
    let mut largest = said();
    largest.cert = vec![0xC0; 16_098];
    let bytes = largest.write();
    assert_eq!(bytes.len(), 16_384);
    assert_eq!(read(&bytes), Ok(largest));

    let larger = with_field(3, vec![0xC0; 16_099]);
    assert_eq!(larger.len(), 16_385);
    let over = Some(ReadError::OverBudget);
    let malformed = Some(ReadError::Malformed);
    assert_eq!(read_with(&larger, (16_384, 10)), (over, (16_384, 10)));
    assert_eq!(read_with(&larger, (16_385, 10)), (malformed, (0, 0)));
    // The size comes before the signature.
    let larger = with_wrong_signature(larger);
    assert_eq!(read_with(&larger, (16_385, 10)), (malformed, (0, 0)));
}

#[test]
fn of_two_faults_the_earlier_is_named() {
    let wrong_label = with_wrong_label(example());
    assert_eq!(
        read_with(&wrong_label, (290, 10)).0,
        Some(ReadError::OverBudget)
    );
    assert_eq!(
        read(&with_wrong_signature(wrong_label)),
        Err(ReadError::Malformed)
    );
    let wrong_width = with_field(1, vec![0; 15]);
    assert_eq!(read(&wrong_width), Err(ReadError::Malformed));
    assert_eq!(
        read(&with_wrong_signature(wrong_width)),
        Err(ReadError::NotSigned)
    );
}
