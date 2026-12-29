#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as the list of a message: as they are, and with the right hash behind them, since random bytes
//! never carry one. A list that is accepted has 2 to 100 records and must come back byte for byte, and one
//! that is refused for its length is never opened.

use inkfold_spool::{Budget, Name, encode_list, read_list};
use libfuzzer_sys::fuzz_target;

const LONGEST: usize = 36 + 32 * 100;

fn read(list: &[u8]) {
    // The name that the first entry asks for, or the target would rarely get past it.
    let id = |at: usize| {
        let bytes = list.get(at..at + 16);
        bytes.map_or([0; 16], |bytes| bytes.try_into().unwrap())
    };
    let first = Name::of(id(4), id(20));
    let mut opened = false;
    let open = || {
        opened = true;
        Ok(list)
    };
    let mut budget = Budget::new(LONGEST);
    let result = read_list(open, list.len() as u64, &first, &mut budget);
    let charged = if opened { list.len() } else { 0 };
    assert_eq!(LONGEST - budget.remaining(), charged);
    let Ok(names) = result else { return };
    assert!((2..=100).contains(&names.len()));
    assert_eq!(names[0], first);
    assert_eq!(encode_list(names.iter()), list);
}

fuzz_target!(|input: &[u8]| {
    read(input);
    read(&[input, blake3::hash(input).as_bytes()].concat());
});
