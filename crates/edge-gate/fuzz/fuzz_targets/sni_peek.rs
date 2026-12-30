#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as the start of a connection: as they are, and as the body of a ClientHello in one record, since
//! random bytes rarely carry the right lengths. The answer must not depend on how the bytes are cut, and the
//! reader must not ask for more than the budget covers.

#[path = "../../src/sni.rs"]
mod sni;

use libfuzzer_sys::fuzz_target;
use sni::{Answer, Budget, Reader};

/// Below the longest input, so that both sides of it are reached.
const BYTES: usize = 4_096;

fn read(input: &[u8]) {
    let new = || Reader::new(Budget::new(BYTES, 16));
    let whole = new().read(input);
    let mut reader = new();
    let mut by_byte = Answer::More;
    for end in 1..=input.len() {
        by_byte = reader.read(&input[..end]);
        if by_byte != Answer::More {
            break;
        }
    }
    assert!(whole == by_byte);
    match whole {
        Answer::More => assert!(input.len() < BYTES),
        Answer::Name(name) => assert!((1..BYTES).contains(&name.len())),
        _ => {}
    }
}

fuzz_target!(|input: &[u8]| {
    read(input);
    let Ok(fragment) = u16::try_from(input.len() + 4) else {
        return;
    };
    let [high, low] = fragment.to_be_bytes();
    let [_, a, b, c] = u32::from(fragment - 4).to_be_bytes();
    read(&[&[22, 3, 1, high, low, 1, a, b, c], input].concat());
});
