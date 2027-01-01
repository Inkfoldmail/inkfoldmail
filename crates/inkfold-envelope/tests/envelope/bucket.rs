//! Which bucket a body gets (card T05c, SCR-138). The sizes stand here as literals.

use inkfold_envelope::{BUCKET_SIZES, SizeBucket, smallest_bucket};
use proptest::prelude::*;

const SIZES: [u64; 8] = [
    4_096, 16_384, 65_536, 262_144, 1_048_576, 4_194_304, 16_777_216, 67_108_864,
];

fn number(smallest_body: u64) -> Option<u8> {
    smallest_bucket(smallest_body).map(SizeBucket::number)
}

/// Test 3: at, below and above each size. 67,092,404 bytes is the message whose smallest body is the
/// largest size.
#[test]
fn a_body_gets_the_smallest_bucket_that_holds_it() {
    for (at, &size) in (0u8..).zip(&SIZES) {
        assert_eq!(number(size - 1), Some(at), "{size} - 1");
        assert_eq!(number(size), Some(at), "{size}");
        assert_eq!(number(size + 1), (at < 7).then_some(at + 1), "{size} + 1");
    }
    assert_eq!(number(0), Some(0));
    assert_eq!(number(u64::MAX), None);
}

/// Test 15, owed by SCR-047: the index of a size is the number of its bucket, and there is no ninth.
#[test]
fn the_sizes_and_the_numbers_of_the_buckets_are_one_list() {
    assert_eq!(BUCKET_SIZES.len(), 8);
    for (number, &size) in (0u8..).zip(&BUCKET_SIZES) {
        let bucket = SizeBucket::try_from(number).unwrap();
        assert_eq!(smallest_bucket(size as u64), Some(bucket));
    }
    assert!(SizeBucket::try_from(8).is_err());
}

proptest! {
    /// Test 16, the bucket half.
    #[test]
    fn any_length_gets_the_smallest_bucket(length in 0..70_000_000u64) {
        let expected = SIZES.iter().position(|&size| length <= size);
        prop_assert_eq!(number(length).map(usize::from), expected);
    }
}
