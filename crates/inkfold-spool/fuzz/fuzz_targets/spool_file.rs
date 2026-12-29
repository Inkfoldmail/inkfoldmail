#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as a spool file: as they are, and with the right trailer behind them, since random bytes never
//! carry one. No check may leave more budget than there was, and a file that is accepted must come back byte
//! for byte when its header and its parts are written again.

use inkfold_spool::{Budget, Name, check};
use libfuzzer_sys::fuzz_target;

const BUDGET: usize = 1 << 20;

fn read(file: &[u8]) {
    // The name that the header asks for, or the target would rarely get past the ids.
    let id = |at: usize| {
        let bytes = file.get(at..at + 16);
        bytes.map_or([0; 16], |bytes| bytes.try_into().unwrap())
    };
    let name = Name::of(id(7), id(23));
    let mut budget = Budget::new(BUDGET);
    let result = check(file, file.len() as u64, &name, &mut budget);
    assert!(budget.remaining() <= BUDGET);
    let Ok(checked) = result else { return };
    // Everything but the magic, `hdr_len`, the signature and the trailer.
    assert_eq!(BUDGET - budget.remaining(), file.len() - 102);

    let Ok(mut again) = checked.header().encode() else {
        // Only the writer has this bound.
        assert!(checked.header().routing.len() > 65_418);
        return;
    };
    let mut parts = checked.parts(Box::new(file)).unwrap();
    let mut buffer = [0; 61];
    loop {
        match parts.read(&mut buffer).unwrap() {
            0 => break,
            read => again.extend(&buffer[..read]),
        }
    }
    again.extend(checked.edge_sig());
    again.extend(blake3::hash(&again).as_bytes());
    assert_eq!(again, file);
}

fuzz_target!(|input: &[u8]| {
    read(input);
    read(&[input, blake3::hash(input).as_bytes()].concat());
});
