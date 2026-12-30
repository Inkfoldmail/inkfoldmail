//! The bytes of SCR-097, section 2, and its example.

use std::time::Duration;

use super::super::journal::{self, encode_mark, encode_store};
use super::super::name::Kind;
use super::super::*;
use super::{NOW, STORE_NAME, attempted};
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

/// With a budget of the length of the file, as the store makes it.
fn read_mark(bytes: &[u8]) -> Result<u64, Unread> {
    journal::read_mark(bytes, bytes.len() as u64, &mut Budget::new(bytes.len()))
}

fn read_store(bytes: &[u8]) -> Result<[u8; 16], Unread> {
    journal::read_store(bytes, bytes.len() as u64, &mut Budget::new(bytes.len()))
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
    assert_eq!(read.journal.head, example_head());
    assert_eq!(read.lines, example_lines());
    assert_eq!(read.torn, 0);
    assert_eq!(read.encode().unwrap(), example);
    // What a running store appends, line by line.
    let mut journal = Journal::new(example_head()).unwrap();
    let mut bytes = example_head().encode();
    for line in example_lines() {
        let (next, line_bytes, stored) = journal.with(&line).unwrap();
        assert_eq!(stored, line);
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
        assert_eq!(FileName::parse(text.as_ref()), Some((name, kind)));
    }

    let mark = hex("56 4f 4c 31 01 00 00 00 00 6b 38 3e 00
         194016e1204c89d728d873ce0779297414f00b35b1b7520422500d5eabe4356b");
    let found = example_head().accepted + 86_400;
    assert_eq!(encode_mark(found), mark);
    assert!(matches!(read_mark(&mark[..]), Ok(time) if time == found));

    let store = hex("56 4f 53 31 01 e0e1e2e3e4e5e6e7e8e9eaebecedeeef
         2d966ccab2691c98334e5de49dbdcdf2f4fed5e3dc0f270d83e68eefff561f4f");
    assert_eq!(encode_store(run_of(0xe0)), store);
    assert!(matches!(read_store(&store[..]), Ok(name) if name == run_of(0xe0)));
}

/// Puts the right hashes in: that of the head, and that of each whole line.
fn with_right_hashes(mut bytes: Vec<u8>) -> Vec<u8> {
    let mut before = *blake3::hash(&bytes[..130]).as_bytes();
    bytes[130..162].copy_from_slice(&before);
    for line in bytes[162..].as_chunks_mut::<257>().0 {
        before = *blake3::hash(&[&before, &line[..225]].concat()).as_bytes();
        line[225..].copy_from_slice(&before);
    }
    bytes
}

/// The kind, the age, the id and the slots of a line.
type Raw<'a> = (u8, u8, u8, &'a [(usize, u16)]);

/// The example's head and these lines.
fn raw(recipients: u8, lines: &[Raw<'_>]) -> Vec<u8> {
    let mut bytes = example_head().encode();
    bytes[97] = recipients;
    for (kind, age, id, slots) in lines {
        let mut line = [0; 257];
        line[0] = *kind;
        line[8] = *age;
        line[9..25].fill(*id);
        for (slot, value) in *slots {
            line[25 + 2 * slot..27 + 2 * slot].copy_from_slice(&value.to_be_bytes());
        }
        bytes.extend(line);
    }
    with_right_hashes(bytes)
}

fn is_damaged(bytes: &[u8]) -> bool {
    matches!(read(bytes), Err(Unread::Damaged))
}

const DELIVERED: u16 = 0x10fa;
const DOT: Raw = (11, 0, 0, &[(0, 1), (1, 1)]);
const BOTH: Raw = (1, 2, 0, &[(0, DELIVERED), (1, DELIVERED)]);
const FAILED: Raw = (1, 2, 0, &[(0, DELIVERED), (1, 0x2000)]);
const BOUNCE: Raw = (5, 0, 9, &[(1, 1)]);

#[test]
fn every_kind_of_line_is_read_and_written_again() {
    let journals: [&[Raw]; 4] = [
        &[DOT, BOTH, (7, 0, 0, &[]), (10, 0, 0, &[])],
        &[
            (3, 0, 1, &[]),
            (6, 0, 1, &[]),
            (4, 0, 2, &[]),
            (6, 0, 2, &[]),
        ],
        &[(2, 7, 0, &[]), (9, 0, 0, &[])],
        &[FAILED, BOUNCE, (6, 0, 9, &[]), (8, 0, 0, &[])],
    ];
    let mut kinds = std::collections::BTreeSet::new();
    for lines in journals {
        let bytes = raw(2, lines);
        let read = read(&bytes).ok().unwrap();
        assert_eq!(read.lines.len(), lines.len());
        assert_eq!(read.encode().unwrap(), bytes);
        kinds.extend(lines.iter().map(|line| line.0));
    }
    assert!(kinds.into_iter().eq(1..=11));
    // 12 is reserved for the open point O2.
    for kind in [0, 12, 13, 255] {
        assert!(is_damaged(&raw(2, &[(kind, 0, 0, &[])])), "kind {kind}");
        assert!(
            is_damaged(&raw(2, &[(kind, 0, 9, &[(0, 1)])])),
            "kind {kind}"
        );
    }
}

#[test]
fn each_result_is_one_of_the_table() {
    let result = |value| raw(2, &[(1, 2, 0, &[(1, value)])]);
    for (value, outcome) in [
        (0x1000 + 100, Outcome::Delivered(100)),
        (0x1000 + 999, Outcome::Delivered(999)),
        (0x2000, Outcome::Failed(None)),
        (0x2000 + 100, Outcome::Failed(Some(100))),
        (0x3000, Outcome::Deferred(None)),
        (0x3000 + 999, Outcome::Deferred(Some(999))),
        (0x4000, Outcome::Unanswered),
    ] {
        let read = read(&result(value)).ok().unwrap();
        assert!(read.lines == [attempted(2, &[(1, outcome)])], "{value:x}");
    }
    let wrong = [
        0x1000,
        0x1000 + 99,
        0x1000 + 1000,
        0x2000 + 99,
        0x2000 + 1000,
        0x3000 + 1,
        0x3fff,
        0x4000 + 250,
        250,
        0x5000,
        0xf000 + 250,
    ];
    for value in wrong {
        assert!(is_damaged(&result(value)), "{value:x}");
    }
}

#[test]
fn a_fault_behind_right_hashes_is_damage() {
    let faults: [(&str, &[Raw]); 28] = [
        ("a result with an id", &[(1, 2, 9, &[(0, DELIVERED)])]),
        ("no result", &[(1, 2, 0, &[])]),
        (
            "a result above the recipients",
            &[(1, 2, 0, &[(2, DELIVERED)])],
        ),
        (
            "a result in the last slot",
            &[(1, 2, 0, &[(99, DELIVERED)])],
        ),
        ("a clock with an id", &[(2, 7, 9, &[])]),
        ("a clock with a slot", &[(2, 7, 0, &[(0, 1)])]),
        ("a notice with an age", &[(3, 1, 9, &[])]),
        ("a notice with a slot", &[(4, 0, 9, &[(0, 1)])]),
        ("a bounce with an age", &[FAILED, (5, 1, 9, &[(1, 1)])]),
        ("a bounce for nobody", &[FAILED, (5, 0, 9, &[])]),
        ("a name that is not 1", &[FAILED, (5, 0, 9, &[(1, 2)])]),
        ("a bounce above the recipients", &[(5, 0, 9, &[(2, 1)])]),
        ("stored with an age", &[(3, 0, 9, &[]), (6, 1, 9, &[])]),
        (
            "stored with a slot",
            &[(3, 0, 9, &[]), (6, 0, 9, &[(0, 1)])],
        ),
        ("an end with an age", &[(9, 1, 0, &[])]),
        ("an end with an id", &[(9, 0, 1, &[])]),
        ("an end with a slot", &[(9, 0, 0, &[(0, 1)])]),
        ("a dot with an age", &[(11, 1, 0, &[(0, 1)])]),
        ("a dot with an id", &[(11, 0, 1, &[(0, 1)])]),
        ("a dot for nobody", &[(11, 0, 0, &[])]),
        // The queue is not asked about this line.
        ("a dot above the recipients", &[(11, 0, 0, &[(2, 1)])]),
        // What `Queue::apply` refuses.
        ("a second success", &[BOTH, BOTH]),
        ("stored but not reserved", &[(6, 0, 9, &[])]),
        ("the wrong end", &[BOTH, (8, 0, 0, &[])]),
        // The order.
        ("confirmed before the end", &[(10, 0, 0, &[])]),
        ("a line after the end", &[(9, 0, 0, &[]), (2, 7, 0, &[])]),
        ("a second end", &[(9, 0, 0, &[]), (9, 0, 0, &[])]),
        (
            "confirmed twice",
            &[(9, 0, 0, &[]), (10, 0, 0, &[]), (10, 0, 0, &[])],
        ),
    ];
    for (what, lines) in faults {
        assert!(is_damaged(&raw(2, lines)), "{what}");
    }
}

#[test]
fn the_line_after_the_dot_has_a_result_for_each_of_its_recipients() {
    let one: Raw = (11, 0, 0, &[(1, 1)]);
    for good in [
        &[DOT, BOTH][..],
        &[one, BOTH],
        &[one, (1, 2, 0, &[(1, 0x4000)])],
        &[one],
    ] {
        assert!(read(&raw(2, good)).is_ok());
    }
    let one_result: Raw = (1, 2, 0, &[(0, DELIVERED)]);
    for bad in [
        &[DOT, one_result][..],
        &[one, one_result],
        &[DOT, DOT],
        &[DOT, (9, 0, 0, &[])],
        &[DOT, (2, 7, 0, &[])],
        &[DOT, (3, 0, 9, &[])],
    ] {
        assert!(is_damaged(&raw(2, bad)));
    }
}

#[test]
fn each_field_of_the_head_has_its_limits() {
    let with = |change: &dyn Fn(&mut Head)| {
        let mut head = example_head();
        change(&mut head);
        let bytes = head.encode();
        let mut budget = Budget::new(bytes.len());
        read_journal(&bytes[..], 162, &head.name, &mut budget).is_ok()
    };
    assert!(with(&|head| head.name.number = 1));
    assert!(!with(&|head| head.name.number = 0));
    assert!(with(&|head| head.name.number = u64::MAX));
    assert!(!with(&|head| head.size = 0));
    assert!(with(&|head| head.size = 1));
    assert!(with(&|head| head.size = 75_497_472));
    assert!(!with(&|head| head.size = 75_497_473));
    assert!(!with(&|head| head.recipients = 0));
    assert!(with(&|head| head.recipients = 1));
    assert!(with(&|head| head.recipients = 100));
    assert!(!with(&|head| head.recipients = 101));
    assert!(with(&|head| head.key_ends = head.accepted));
    assert!(!with(&|head| head.key_ends = head.accepted - 1));
    assert!(with(&|head| (head.accepted, head.key_ends) = (0, u64::MAX)));

    // The hundredth recipient has the last slot.
    let last = raw(100, &[(1, 2, 0, &[(99, DELIVERED)])]);
    assert_eq!(
        read(&last).ok().unwrap().lines,
        [attempted(2, &[(99, Outcome::Delivered(250))])]
    );
    // Ids that are not those of the name.
    for at in [5, 12, 13, 28, 29, 44] {
        let mut bytes = example();
        bytes[at] ^= 1;
        assert!(is_damaged(&with_right_hashes(bytes)), "byte {at}");
    }
}

#[test]
fn a_journal_cut_at_every_length_keeps_its_whole_lines() {
    let example = example();
    for len in 0..=example.len() {
        let read = read(&example[..len]);
        let Some(lines) = len.checked_sub(162) else {
            assert!(matches!(read, Err(Unread::Damaged)), "{len}");
            continue;
        };
        let read = read.ok().unwrap();
        assert!(read.lines == example_lines()[..lines / 257], "{len}");
        assert_eq!(read.torn, lines % 257);
        assert_eq!(read.encode().unwrap(), example[..len - read.torn]);
    }
}

#[test]
fn a_changed_byte_is_damage_and_the_fifth_an_unknown_version() {
    let example = example();
    for at in 0..example.len() {
        let mut bytes = example.clone();
        bytes[at] ^= 0x10;
        match read(&bytes) {
            Err(Unread::NewerVersion) => assert_eq!(at, 4),
            // The last whole line is counted by itself.
            Err(Unread::BadLastLine) => assert!(at >= 1_447, "byte {at}"),
            Err(Unread::Damaged) => assert!(at != 4 && at < 1_447, "byte {at}"),
            _ => panic!("byte {at}"),
        }
    }
    // Also with a torn line behind it.
    let mut torn = example;
    torn[1_500] ^= 1;
    torn.push(0);
    assert!(matches!(read(&torn), Err(Unread::BadLastLine)));
}

#[test]
fn two_lines_exchanged_are_damage() {
    let mut bytes = example();
    let (_, lines) = bytes.split_at_mut(162);
    let (first, second) = lines.split_at_mut(257);
    first.swap_with_slice(&mut second[..257]);
    assert!(is_damaged(&bytes));
}

#[test]
fn a_line_that_cannot_be_written_is_refused() {
    let before = [0; 32];
    let results = |results: &[(u8, Outcome)]| attempted(2, results).encode(&before);
    assert!(results(&[(99, Outcome::Delivered(250))]).is_some());
    assert!(results(&[(100, Outcome::Delivered(250))]).is_none());
    assert!(results(&[(0, Outcome::Delivered(0))]).is_none());
    assert!(results(&[(0, Outcome::Failed(Some(0)))]).is_none());
    assert!(results(&[(0, Outcome::Failed(Some(99)))]).is_none());
    assert!(results(&[(0, Outcome::Deferred(Some(1000)))]).is_none());
    assert!(results(&[(0, Outcome::Unanswered), (0, Outcome::Unanswered)]).is_none());
    assert!(results(&[]).is_none());
    assert!(Line::BeforeDot(vec![]).encode(&before).is_none());
    assert!(Line::BeforeDot(vec![1, 1]).encode(&before).is_none());
}

#[test]
fn inv_5_the_budget_of_a_journal_is_charged_to_the_byte() {
    let example = example();
    let name = example_head().name;
    let with = |bytes: &[u8], budget| {
        let mut budget = Budget::new(budget);
        let read = read_journal(bytes, bytes.len() as u64, &name, &mut budget);
        (read, budget.remaining())
    };
    let (read, left) = with(&example, 1_704 + 5);
    assert!(read.is_ok());
    assert_eq!(left, 5);
    assert!(with(&example, 1_704).0.is_ok());
    // One byte less, before each piece. Nothing is taken then.
    for (budget, left) in [(161, 161), (162 + 256, 256), (1_703, 256)] {
        let (read, remaining) = with(&example, budget);
        assert!(matches!(read, Err(Unread::OverBudget)));
        assert_eq!(remaining, left);
    }
    // A torn line is not read, and a length that no journal has costs nothing.
    assert_eq!(with(&example[..1_703], 2_000).1, 2_000 - 1_447);
    assert_eq!(with(&example[..161], 2_000).1, 2_000);
    // A mark and a store file, of the right length and one byte longer: only the first five bytes of that are read.
    for budget in 0..=54 {
        for len in [45, 46] {
            let bytes = [&encode_mark(NOW)[..], &[0]].concat();
            let mut left = Budget::new(budget);
            let read = journal::read_mark(&bytes[..len], len as u64, &mut left);
            assert_eq!(read.is_ok(), len == 45 && budget >= 45);
            let taken = match budget {
                0..5 => 0,
                45.. if len == 45 => 45,
                _ => 5,
            };
            assert_eq!(budget - left.remaining(), taken);
        }
        let mut left = Budget::new(budget);
        let read = journal::read_store(&encode_store(STORE_NAME)[..], 53, &mut left);
        assert_eq!(read.is_ok(), budget >= 53);
        assert_eq!(matches!(read, Err(Unread::OverBudget)), budget < 53);
    }
    // The budget of a file is its length, and never more than the largest.
    assert_eq!(Budget::of_file(44, 45), Budget::new(44));
    assert_eq!(Budget::of_file(u64::MAX, 45), Budget::new(45));
}

#[test]
fn a_journal_has_at_most_16384_lines() {
    assert_eq!(MAX_LINES, 16_384);
    let clock: Raw = (2, 7, 0, &[]);
    let mut bytes = raw(2, &vec![clock; 16_384]);
    assert_eq!(bytes.len(), 4_210_850);
    assert_eq!(read(&bytes).ok().unwrap().lines.len(), 16_384);
    // Torn bytes are above the bound too.
    bytes.push(0);
    assert!(is_damaged(&bytes));
    assert!(is_damaged(&raw(2, &vec![clock; 16_385])));
}

#[test]
fn a_mark_or_store_file_of_another_length_or_with_a_changed_byte_is_refused() {
    let mark = encode_mark(NOW);
    let store = encode_store(STORE_NAME);
    let longer = |bytes: &[u8]| [bytes, &[0]].concat();
    for len in 0..=46 {
        let bytes = longer(&mark);
        let read = read_mark(&bytes[..len]);
        assert_eq!(read.is_ok(), len == 45, "{len}");
        assert!(len == 45 || matches!(read, Err(Unread::Damaged)));
    }
    for len in 0..=54 {
        let bytes = longer(&store);
        let read = read_store(&bytes[..len]);
        assert_eq!(read.is_ok(), len == 53, "{len}");
        assert!(len == 53 || matches!(read, Err(Unread::Damaged)));
    }
    for at in 0..45 {
        let mut bytes = mark.clone();
        bytes[at] ^= 1;
        let read = read_mark(&bytes[..]);
        assert_eq!(
            matches!(read, Err(Unread::NewerVersion)),
            at == 4,
            "byte {at}"
        );
        assert!(read.is_err());
    }
    for at in 0..53 {
        let mut bytes = store.clone();
        bytes[at] ^= 1;
        let read = read_store(&bytes[..]);
        assert_eq!(
            matches!(read, Err(Unread::NewerVersion)),
            at == 4,
            "byte {at}"
        );
        assert!(read.is_err());
    }
}

#[test]
fn a_name_has_one_spelling() {
    let good = example_head().name.file(Kind::Journal);
    let bad = [
        good.to_uppercase(),
        good.replace(".voj", ".vsp"),
        good.replace(".voj", ".voj.voj"),
        good.replace(".voj", ""),
        format!("{good}\n"),
        format!("0{good}"),
        good[1..].to_owned(),
        good.replacen('0', "+", 1),
        good.replacen('-', "_", 1),
        good.replace("a3-a4", "a3a4"),
        good.replace("-a4a5", "a-4a5"),
        String::new(),
        "store".into(),
    ];
    for bad in bad {
        assert!(FileName::parse(bad.as_ref()).is_none(), "{bad}");
    }
}
