//! The worked example, and the seeds of the fuzz target. They are stored bytes: a change that no longer reads them
//! breaks every bundle written before it.

use core::time::Duration;

use inkfold_crypto::hpke::Suite;

use crate::support::{count, example, fields, read, said, signed_fields, signed_part};

#[test]
fn the_writer_gives_the_bytes_of_the_example() {
    let written = said().write();
    assert_eq!(written[..227], signed_part());
    assert_eq!(written, example());
    assert_eq!(said().write(), written);
}

#[test]
fn inv_2_the_reader_gives_the_eight_values_of_the_example_and_no_private_key() {
    assert_eq!(read(&example()), Ok(said()));
}

/// Else the tests that change a field would start from something else.
#[test]
fn the_layout_written_by_hand_is_the_example() {
    assert_eq!(signed_fields(&fields()), example());
}

#[test]
fn versions_and_expiries_at_both_ends_come_back() {
    for number in [0, u64::MAX] {
        let mut version = said();
        version.version = number;
        assert_eq!(read(&version.write()), Ok(version));
        let mut expires = said();
        expires.expires = Duration::from_secs(number);
        assert_eq!(read(&expires.write()), Ok(expires));
    }
}

#[test]
fn a_bundle_stored_in_the_seeds_still_reads() {
    let mut suite_2 = said();
    suite_2.suite = Suite::XWing;
    suite_2.key = count::<1216>(0).to_vec();
    let stored: [(&[u8], _); 2] = [
        (
            include_bytes!("../../fuzz/seeds/keybundle_decode/suite-1"),
            said(),
        ),
        (
            include_bytes!("../../fuzz/seeds/keybundle_decode/suite-2"),
            suite_2,
        ),
    ];
    assert_eq!(stored[0].0, example());
    for (bytes, expected) in stored {
        assert_eq!(expected.write(), bytes);
        assert_eq!(read(bytes), Ok(expected));
    }
}
