//! The bytes of SCR-097, section 2, and its example.

use std::time::Duration;

use super::super::journal::{encode_mark, encode_store, read_mark, read_store};
use super::super::name::Kind;
use super::super::*;
use crate::queue::{Outcome, Report};

pub(crate) fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    let (pairs, []) = digits.as_chunks::<2>() else {
        panic!("half a byte");
    };
    let pair = |pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    pairs.iter().map(|digits| pair(&digits[..])).collect()
}

/// The 16 bytes from `first` on, counted up.
pub(crate) fn run_of(first: u8) -> [u8; 16] {
    std::array::from_fn(|at| first + u8::try_from(at).unwrap())
}

pub(crate) fn example_head() -> Head {
    Head {
        name: FileName {
            number: 301,
            id: Id {
                submission: run_of(0),
                account: run_of(0xa0),
            },
        },
        key_id: std::array::from_fn(|at| 0x40 + u8::try_from(at).unwrap()),
        size: 3,
        accepted: 1_798_761_600,
        key_ends: 1_798_761_600 + 20 * 86_400,
        recipients: 2,
        parcel: *blake3::hash(b"abc").as_bytes(),
    }
}

pub(crate) fn example_lines() -> Vec<Line> {
    let id = run_of(0xc0);
    vec![
        Line::BeforeDot(vec![0, 1]),
        Line::Fact(Fact::Attempted {
            ended: Duration::from_secs(2),
            results: vec![
                (0, Outcome::Delivered(250)),
                (1, Outcome::Failed(Some(550))),
            ],
        }),
        Line::Fact(Fact::Reserved {
            id,
            report: Report::Bounce(vec![1]),
        }),
        Line::Fact(Fact::Stored(id)),
        Line::Fact(Fact::Ended(End::Undelivered)),
        Line::OutDone,
    ]
}

/// Copied by hand from SCR-097, "Example".
pub(crate) fn example() -> Vec<u8> {
    let mut bytes = hex("56 4f 4a 31  01  00 00 00 00 00 00 01 2d
         00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
         a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 aa ab ac ad ae af
         40 41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f
         50 51 52 53 54 55 56 57 58 59 5a 5b 5c 5d 5e 5f
         00 00 00 03
         00 00 00 00 6b 36 ec 80   00 00 00 00 6b 51 4a 80   02
         6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85
         d977faac77fa1b3506b891ecddcfb48c5d7085f942e90848f10027ae0bbfefb2");
    let id = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf";
    // The kind, the age, the id, the first two slots, and the hash.
    let lines = [
        (
            "0b",
            0,
            "",
            "0001 0001",
            "16eb1866f7706eb62780bc324f6626761af1858e077fdc35c76e1edd35c501ac",
        ),
        (
            "01",
            2,
            "",
            "10fa 2226",
            "c2d9a06164caed231a69a6223532f46848c36dcb4ee381f6c0dd73c322105914",
        ),
        (
            "05",
            0,
            id,
            "0000 0001",
            "752803329294fbc07fa20e31f7230bca4aa6892e0f8f823b3ca2fe0b41e0c55d",
        ),
        (
            "06",
            0,
            id,
            "",
            "2ecc19372aeed6c7696d4f9cd9c3c6bd5d18283e97708ddaafa982a93b4e3134",
        ),
        (
            "08",
            0,
            "",
            "",
            "b42a8bff368211d5dcf8703017f5f16892d92aa2d914f00e503461d69533aeef",
        ),
        (
            "0a",
            0,
            "",
            "",
            "b14ebbbbf4ecb81cf9ec110824e7365b8306c333f316865f479075c1d1aa6af4",
        ),
    ];
    for (kind, age, id, slots, hash) in lines {
        let start = bytes.len();
        bytes.extend(hex(kind));
        bytes.extend([0, 0, 0, 0, 0, 0, 0, age]);
        bytes.extend(hex(id));
        bytes.resize(start + 25, 0);
        bytes.extend(hex(slots));
        bytes.resize(start + 225, 0);
        bytes.extend(hex(hash));
    }
    bytes
}

pub(crate) fn read(bytes: &[u8]) -> Result<Stored, Unread> {
    let mut budget = Budget::new(bytes.len());
    let name = example_head().name;
    read_journal(bytes, bytes.len() as u64, &name, &mut budget)
}

#[test]
fn the_example_of_scr_097_comes_out_byte_for_byte_both_ways() {
    let example = example();
    assert_eq!(example.len(), 1_704);
    let read = read(&example).ok().unwrap();
    assert!(read.journal.head == example_head());
    assert!(read.lines == example_lines());
    assert_eq!(read.torn, 0);
    assert_eq!(read.encode().unwrap(), example);
    // What a running store appends, line by line.
    let mut journal = Journal::new(example_head()).unwrap();
    let mut bytes = example_head().encode();
    for line in example_lines() {
        let (next, line_bytes, stored) = journal.with(&line).unwrap();
        assert!(stored == line);
        bytes.extend(line_bytes);
        journal = next;
    }
    assert_eq!(bytes, example);
    assert!(journal == read.journal);
}

#[test]
fn the_names_the_mark_and_the_store_file_of_the_example() {
    let name = example_head().name;
    let stem =
        "000000000000012d-000102030405060708090a0b0c0d0e0f-a0a1a2a3-a4a5-a6a7-a8a9-aaabacadaeaf";
    for (kind, ending) in [
        (Kind::Journal, "voj"),
        (Kind::Parcel, "vop"),
        (Kind::Mark, "vol"),
    ] {
        let text = format!("{stem}.{ending}");
        assert_eq!(text.len(), 90);
        assert_eq!(name.file(kind), text);
        assert!(FileName::parse(text.as_ref()) == Some((name, kind)));
    }

    let mark = hex("56 4f 4c 31 01 00 00 00 00 6b 38 3e 00
         194016e1204c89d728d873ce0779297414f00b35b1b7520422500d5eabe4356b");
    let found = example_head().accepted + 86_400;
    assert_eq!(encode_mark(found), mark);
    assert!(matches!(read_mark(&mark[..], 45), Ok(time) if time == found));

    let store = hex("56 4f 53 31 01 e0e1e2e3e4e5e6e7e8e9eaebecedeeef
         2d966ccab2691c98334e5de49dbdcdf2f4fed5e3dc0f270d83e68eefff561f4f");
    assert_eq!(encode_store(run_of(0xe0)), store);
    assert!(matches!(read_store(&store[..], 53), Ok(name) if name == run_of(0xe0)));
}
