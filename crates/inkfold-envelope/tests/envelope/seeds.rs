//! The fuzz seeds. The two whole envelopes are stored bytes: a change that no longer opens them breaks
//! every envelope written before it.

use inkfold_envelope::Error;

use crate::support::{PLAINTEXT, ROUTING, keys};

macro_rules! seed {
    ($name:literal) => {
        include_bytes!(concat!("../../fuzz/seeds/envelope_decode/", $name))
    };
}

#[test]
fn an_envelope_stored_in_the_seeds_still_opens() {
    let stored: [&[u8]; 2] = [seed!("suite-1"), seed!("suite-2")];
    for (key, container) in keys().iter().zip(stored) {
        assert_eq!(*key.open(ROUTING, container).unwrap(), *PLAINTEXT);
    }
}

#[test]
fn the_seeds_with_the_other_byte_order_name_an_unknown_suite() {
    let swapped: [&[u8]; 2] = [seed!("suite-1-swapped"), seed!("suite-2-swapped")];
    for (key, container) in keys().iter().zip(swapped) {
        assert_eq!(key.refusal(container), Error::UnknownSuite);
    }
    assert_eq!(swapped[1][..7], *b"VE\x01\x02\x00\x60\x04");
}

#[test]
fn the_seeds_with_a_header_alone_are_cut_short() {
    let headers: [&[u8]; 2] = [seed!("suite-1-header"), seed!("suite-2-header")];
    for (key, container) in keys().iter().zip(headers) {
        assert_eq!(*container, key.header);
        assert_eq!(key.refusal(container), Error::CutShort);
    }
}
