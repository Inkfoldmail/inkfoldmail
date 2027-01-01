use std::fmt::Write as _;

use proptest::collection::{btree_map, vec};
use proptest::prelude::*;

use super::*;
use crate::labels::{EDGE_SEAL_SIG, KEYBUNDLE};

// The example of SCR-088, copied from its text. The keys are disposable.
// These constants are SCR-088's: never regenerate them from the code.
const SEED: [u8; 32] = [0x0b; 32];
const DIR_KEY: [u8; 32] = [0x0d; 32];
const PUBLIC: &str = "66be7e332c7a453332bd9d0a7f7db055f5c5ef1a06ada66d98b39fb6810c473a";
const INSTALL: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const VERSION: u64 = 1_798_502_400;
const EXPIRES_AT: u64 = VERSION + 16 * 24 * 60 * 60;
const DOMAINS: [&str; 2] = ["example.com", "example.org"];
const ALICE: &str = "7bb6476da6de676937f91432e71772f0f3f26575232311b2ec1444a1090f65a5";
const SHOP: &str = "984994a8c64c0ad64f4f0eee0d028309f3def67a6306dd588e464d512d28e2eb";
const BOB: &str = "c0739a0546f154edf15cfb2538038acf1403b86df07dc4d9cb721782f6b07574";
const FIRST_ACCOUNT: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
const SECOND_ACCOUNT: &str = "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
/// The start of the signed part, up to the rows: the label, the version, the expiry, the domains, the length of the rows.
const HEAD: &str = "696e6b666f6c646d61696c2f76312f7369672f6469726563746f7279\
    0000000000000008000000006b32f800\
    0000000000000008000000006b481000\
    0000000000000026000000000000000b6578616d706c652e636f6d000000000000000b6578616d706c652e6f7267\
    0000000000000090";
const SIGNED_SHA_256: &str = "be83b58e2ca8963bcf4750589a718397b55f8feb279b3e49f2e51f1a629b9320";
const SIGNATURE: &str = "d6e593e31025bbaf9240740b902fb1011f6439a426ddb9f5534af53eb0cdbef2\
    34ff723733a969528be5296c57f09837fe1d2ec1b89dcc5b95267ff6facfc109";
/// A second signature that holds over the example, from the review of the card (comment on pull request 168).
const SECOND_SIGNATURE: &str = "5c60ea475a2b3114322026ae1d14fa9ff4a5d6fb9e6e4bd4f048977b5767b2d2\
    8c25e68fb0da57049c5970765f355221a8269addb7d310cb0a11e583dd74da08";

fn hex(digits: &str) -> Vec<u8> {
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(digits: &str) -> [u8; N] {
    hex(digits).try_into().unwrap()
}

fn key() -> SigningKey {
    SigningKey::from_seed(&SEED)
}

/// `LP`, written a second time.
fn lp(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u64).to_be_bytes(), bytes].concat()
}

/// The fields of a Directory as bytes, to be changed by hand.
#[derive(Clone)]
struct Fields([Vec<u8>; 6]);

impl Fields {
    /// 261 bytes as a container.
    fn smallest() -> Self {
        Self([
            VERSION.to_be_bytes().to_vec(),
            EXPIRES_AT.to_be_bytes().to_vec(),
            lp(b"a"),
            vec![0; 48],
            DIR_KEY.to_vec(),
            INSTALL.to_vec(),
        ])
    }

    fn with(mut self, field: usize, bytes: impl Into<Vec<u8>>) -> Self {
        self.0[field] = bytes.into();
        self
    }

    fn domains(self, names: &[&[u8]]) -> Self {
        self.with(
            2,
            names.iter().flat_map(|name| lp(name)).collect::<Vec<_>>(),
        )
    }

    fn part(&self) -> Vec<u8> {
        let fields = self.0.iter().flat_map(|field| lp(field));
        DIRECTORY.as_bytes().iter().copied().chain(fields).collect()
    }

    fn directory(&self) -> Directory {
        read_all(&signed(&self.part())).ok().unwrap()
    }

    /// Taken by an edge that has none.
    fn current(&self) -> Current {
        match decide(self.directory(), None, &INSTALL, now(0)) {
            Ok(Decision::Take(current)) => current,
            _ => panic!("not taken"),
        }
    }
}

/// `part` with a good signature, whatever is in it.
fn signed(part: &[u8]) -> Vec<u8> {
    let signature = ed25519::sign(DIRECTORY, &key(), part).unwrap();
    [part, &signature].concat()
}

fn read_within(container: &[u8], budget: &mut Budget) -> Result<Directory, Refusal> {
    read(&array(PUBLIC), Zeroizing::new(container.to_vec()), budget)
}

fn read_all(container: &[u8]) -> Result<Directory, Refusal> {
    read_within(container, &mut BUDGET.clone())
}

fn refusal(container: &[u8]) -> Option<Refusal> {
    read_all(container).err()
}

/// `seconds` after the version of the example.
fn now(seconds: u64) -> Duration {
    Duration::from_secs(VERSION + seconds)
}

fn row(hmac_addr: &str, account: &str) -> Row {
    Row {
        hmac_addr: array(hmac_addr),
        account: array(account),
    }
}

/// The rows of the example, not in order.
fn rows() -> [Row; 3] {
    [
        row(BOB, SECOND_ACCOUNT),
        row(ALICE, FIRST_ACCOUNT),
        row(SHOP, FIRST_ACCOUNT),
    ]
}

fn contents<'a>(domains: &'a [&'a str], rows: &'a [Row]) -> Contents<'a> {
    Contents {
        version: VERSION,
        expires_at: EXPIRES_AT,
        domains,
        rows,
        dir_key: &DIR_KEY,
        install_id: &INSTALL,
    }
}

fn written(domains: &[&str], rows: &[Row]) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    write(&contents(domains, rows), &key())
}

/// The signed part of the example, put together from the text of SCR-088.
fn example_part() -> Vec<u8> {
    let part = [
        &hex(HEAD)[..],
        &hex(ALICE),
        &hex(FIRST_ACCOUNT),
        &hex(SHOP),
        &hex(FIRST_ACCOUNT),
        &hex(BOB),
        &hex(SECOND_ACCOUNT),
        &lp(&DIR_KEY),
        &lp(&INSTALL),
    ];
    part.concat()
}

fn example() -> Vec<u8> {
    [example_part(), hex(SIGNATURE)].concat()
}

/// `count` rows with ascending keys.
fn many_rows(count: u32) -> Vec<Row> {
    let row = |number: u32| {
        let mut hmac_addr = [0; 32];
        hmac_addr[..4].copy_from_slice(&number.to_be_bytes());
        Row {
            hmac_addr,
            account: array(FIRST_ACCOUNT),
        }
    };
    (0..count).map(row).collect()
}

fn bytes_of(rows: &[Row]) -> Vec<u8> {
    let bytes = |row: &Row| [&row.hmac_addr[..], &row.account].concat();
    rows.iter().flat_map(bytes).collect()
}

/// `count` different names of `length` bytes, ascending.
fn many_names(count: usize, length: usize) -> Vec<String> {
    (0..count)
        .map(|number| format!("{number:02}{}", "a".repeat(length - 2)))
        .collect()
}

#[test]
fn the_example_of_scr_088() {
    use sha2::Digest;

    let part = example_part();
    assert_eq!(part.len(), 322);
    assert_eq!(Sha256::digest(&part)[..], hex(SIGNED_SHA_256));
    assert_eq!(key().public_half(), array(PUBLIC));
    let out = written(&["example.org", "example.com"], &rows()).unwrap();
    assert_eq!(*out, example());

    let directory = read_all(&out).ok().unwrap();
    assert_eq!(directory.version(), VERSION);
    assert_eq!(directory.received(), example());
    let Ok(Decision::Take(current)) = decide(directory, None, &INSTALL, now(0)) else {
        panic!("not taken")
    };
    assert_eq!(current.directory().version(), VERSION);
    for (local, domain, hmac_addr, account) in [
        ("alice", "example.com", ALICE, FIRST_ACCOUNT),
        ("shop", "example.org", SHOP, FIRST_ACCOUNT),
        ("bob", "example.com", BOB, SECOND_ACCOUNT),
    ] {
        let (local, domain) = (local.as_bytes(), domain.as_bytes());
        let row_key = row_key(&DIR_KEY, &DOMAINS, local, domain);
        assert_eq!(row_key, Some(array(hmac_addr)));
        assert!(current.find(local, domain, now(0)) == Answer::Account(array(account)));
    }
    assert!(current.find(b"shop", b"example.com", now(0)) == Answer::Unknown);
}

#[test]
fn the_smallest_and_the_largest_pass() {
    let zero = Row {
        hmac_addr: [0; 32],
        account: [0; 16],
    };
    let smallest = written(&["a"], &[zero]).unwrap();
    assert_eq!(smallest.len(), 261);
    assert_eq!(*smallest, signed(&Fields::smallest().part()));
    assert_eq!(refusal(&smallest), None);

    let names = many_names(20, 253);
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let largest = written(&names, &many_rows(8_192)).unwrap();
    assert_eq!(largest.len(), 398_640);
    assert_eq!(refusal(&largest), None);
}

#[test]
fn the_writer_takes_its_room_once() {
    let names = many_names(20, 253);
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let largest = written(&names, &many_rows(8_192)).unwrap();
    // A buffer that has grown has at least twice its earlier room.
    assert_eq!(largest.capacity(), largest.len());
}

#[test]
fn one_too_many_is_refused() {
    let rows = rows();
    for (count, length, expected) in [
        (20, 253, None),
        (21, 253, Some(Refusal::Malformed)),
        (21, 2, Some(Refusal::Malformed)),
        (1, 254, Some(Refusal::Malformed)),
    ] {
        let names = many_names(count, length);
        let texts: Vec<_> = names.iter().map(String::as_str).collect();
        assert_eq!(written(&texts, &rows).err(), expected);
        let names: Vec<_> = names.iter().map(String::as_bytes).collect();
        let part = Fields::smallest().domains(&names).part();
        assert_eq!(refusal(&signed(&part)), expected);
    }
    for (count, expected) in [(8_192, None), (8_193, Some(Refusal::Malformed))] {
        let rows = many_rows(count);
        assert_eq!(written(&["a"], &rows).err(), expected);
        let part = Fields::smallest().with(3, bytes_of(&rows)).part();
        assert_eq!(refusal(&signed(&part)), expected);
    }
}

#[test]
fn an_empty_directory_is_refused() {
    assert_eq!(written(&[], &rows()).err(), Some(Refusal::Malformed));
    assert_eq!(written(&["a"], &[]).err(), Some(Refusal::Malformed));
    for field in [2, 3] {
        let part = Fields::smallest().with(field, []).part();
        assert_eq!(refusal(&signed(&part)), Some(Refusal::Malformed));
    }
}

#[test]
fn each_refusal_comes_before_the_next() {
    let label = DIRECTORY.as_bytes();
    // Line 1, each half, before another label.
    let long = vec![0; 398_641];
    let mut plenty = Budget {
        bytes: usize::MAX,
        fields: usize::MAX,
    };
    let refused = read_within(&long, &mut plenty).err();
    assert_eq!(refused, Some(Refusal::OverBudget));
    assert_eq!((plenty.bytes, plenty.fields), (usize::MAX, usize::MAX));
    assert_eq!(refusal(&long[1..]), Some(Refusal::WrongLabel));
    for (bytes, fields) in [(9, 26), (10, 25)] {
        let refused = read_within(&[0; 10], &mut Budget { bytes, fields }).err();
        assert_eq!(refused, Some(Refusal::OverBudget));
    }
    // Line 2, before the length.
    for wrong in [&[][..], &label[..27], &[0; 92], KEYBUNDLE.as_bytes()] {
        assert_eq!(refusal(wrong), Some(Refusal::WrongLabel));
    }
    // Line 3, before the signature.
    for behind in [0, 10, 63] {
        let input = [label, &vec![0; behind]].concat();
        assert_eq!(refusal(&input), Some(Refusal::TooShort));
    }
    // Line 4, before the fields, of which there are none.
    let input = [label, &[0; 64]].concat();
    assert_eq!(refusal(&input), Some(Refusal::NotSigned));
    assert_eq!(refusal(&signed(label)), Some(Refusal::Malformed));
}

#[test]
fn every_malformed_part_is_malformed() {
    let malformed = |part: &[u8], what: &str| {
        assert_eq!(refusal(&signed(part)), Some(Refusal::Malformed), "{what}");
    };
    let good = Fields::smallest();
    assert_eq!(refusal(&signed(&good.part())), None);

    for field in [0, 1, 4, 5] {
        let mut wide = good.0[field].clone();
        let narrow = wide.split_off(1);
        malformed(&good.clone().with(field, narrow).part(), "one less");
        wide.extend(&good.0[field]);
        malformed(&good.clone().with(field, wide).part(), "one more");
    }

    // A length that is wrong, for each field and for a name.
    let whole = good.part();
    let mut at = 28;
    let mut lengths = vec![28 + 16 + 16 + 8];
    for field in &good.0 {
        lengths.push(at);
        at += 8 + field.len();
    }
    for at in lengths {
        for length in [whole.len() as u64, 1 << 32, u64::MAX] {
            let mut part = whole.clone();
            part[at..at + 8].copy_from_slice(&length.to_be_bytes());
            malformed(&part, "a length past the end");
        }
    }
    malformed(&whole[..whole.len() - 24], "a missing field");
    malformed(&whole[..whole.len() - 1], "a cut field");
    malformed(&[&whole[..], &[0]].concat(), "a byte left over");
    malformed(&[&whole[..], &lp(&[])].concat(), "a seventh field");

    for name in [
        "",
        "A",
        "exAmple.com",
        ".a",
        "a.",
        ".",
        "a..b",
        "xn--a",
        "a.xn--b",
        "a_b",
        "a b",
        "a+b",
        "b\u{fc}cher.example",
    ] {
        malformed(&good.clone().domains(&[name.as_bytes()]).part(), name);
        assert_eq!(written(&[name], &rows()).err(), Some(Refusal::Malformed));
    }
    malformed(&good.clone().domains(&[b"\xff"]).part(), "no text");
    for name in ["a", "-", "-a.b-", "xn-.a", "axn--b", "0.9"] {
        let part = good.clone().domains(&[name.as_bytes()]).part();
        assert_eq!(refusal(&signed(&part)), None, "{name}");
    }
    for names in [[&b"a"[..], b"a"], [b"b", b"a"]] {
        malformed(&good.clone().domains(&names).part(), "the order of names");
    }
    assert_eq!(
        written(&["a", "a"], &rows()).err(),
        Some(Refusal::Malformed)
    );

    for length in [47, 49] {
        malformed(
            &good.clone().with(3, vec![0; length]).part(),
            "no whole rows",
        );
    }
    let [first, second] = [many_rows(2)[0], many_rows(2)[1]];
    for rows in [[first, first], [second, first]] {
        malformed(&good.clone().with(3, bytes_of(&rows)).part(), "row order");
    }
}

#[test]
fn the_order_of_domains_is_that_of_the_names() {
    let good = Fields::smallest();
    let names = [&b"aa.example"[..], b"b.example"];
    let part = good.clone().domains(&names).part();
    assert_eq!(refusal(&signed(&part)), None);
    let [a, b] = names;
    let part = good.clone().domains(&[b, a]).part();
    assert_eq!(refusal(&signed(&part)), Some(Refusal::Malformed));
    let out = written(&["b.example", "aa.example"], &rows()).unwrap();
    assert_eq!(out[60 + 8..][..35], good.domains(&names).0[2]);

    // One address with two accounts, in either order.
    let one = row(ALICE, FIRST_ACCOUNT);
    let other = row(ALICE, SECOND_ACCOUNT);
    for rows in [[one, other], [other, one]] {
        assert_eq!(written(&["a"], &rows).err(), Some(Refusal::Malformed));
        let part = Fields::smallest().with(3, bytes_of(&rows)).part();
        assert_eq!(refusal(&signed(&part)), Some(Refusal::Malformed));
    }
}

#[test]
fn one_bit_changed_anywhere_is_refused() {
    let good = signed(&Fields::smallest().part());
    assert_eq!(good.len(), 261);
    for bit in 0..good.len() * 8 {
        let mut changed = good.clone();
        changed[bit / 8] ^= 1 << (bit % 8);
        let expected = if bit / 8 < 28 {
            Refusal::WrongLabel
        } else {
            Refusal::NotSigned
        };
        assert_eq!(refusal(&changed), Some(expected), "bit {bit}");
    }
}

#[test]
fn a_directory_is_no_other_signed_object_and_the_reverse() {
    let public = array(PUBLIC);
    let part = example_part();
    let signature = array(SIGNATURE);
    for label in [KEYBUNDLE, EDGE_SEAL_SIG] {
        assert_eq!(
            ed25519::verify(label, &public, &part, &signature),
            Err(ed25519::Refusal::WrongLabel)
        );
        // The same fields behind the other label.
        let other = [label.as_bytes(), &part[DIRECTORY.as_bytes().len()..]].concat();
        assert_eq!(
            ed25519::verify(label, &public, &other, &signature),
            Err(ed25519::Refusal::NotSigned)
        );
        let of_other = ed25519::sign(label, &key(), &other).unwrap();
        let container = [&other[..], &of_other].concat();
        assert_eq!(refusal(&container), Some(Refusal::WrongLabel));
        let container = [&part[..], &of_other].concat();
        assert_eq!(refusal(&container), Some(Refusal::NotSigned));
    }
}

#[test]
fn inv_5_the_budget_is_taken_before_the_bytes() {
    for container in [example(), signed(&Fields::smallest().part())] {
        let bytes = container.len();
        let mut exact = Budget { bytes, fields: 26 };
        assert!(read_within(&container, &mut exact).is_ok());
        assert_eq!((exact.bytes, exact.fields), (0, 0));

        let mut more = Budget {
            bytes: bytes + 7,
            fields: 29,
        };
        assert!(read_within(&container, &mut more).is_ok());
        assert_eq!((more.bytes, more.fields), (7, 3));

        for (bytes, fields) in [(bytes - 1, 26), (bytes, 25)] {
            let mut less = Budget { bytes, fields };
            let refused = read_within(&container, &mut less).err();
            assert_eq!(refused, Some(Refusal::OverBudget));
            assert_eq!((less.bytes, less.fields), (bytes, fields));
        }
    }
    // It stays charged after a later refusal.
    let mut budget = BUDGET;
    assert!(read_within(&[0; 100], &mut budget).is_err());
    assert_eq!((budget.bytes, budget.fields), (398_540, 0));
}

/// A Directory with these numbers, for `install`.
fn directory(version: u64, expires_at: u64, install: [u8; 16]) -> Directory {
    Fields::smallest()
        .with(0, version.to_be_bytes())
        .with(1, expires_at.to_be_bytes())
        .with(5, install)
        .directory()
}

/// The refusal of a Directory with these numbers, at `now`. `None` if it is taken as a new one.
fn decided(new: (u64, u64), at_hand: Option<&Directory>, now: Duration) -> Option<Refusal> {
    match decide(directory(new.0, new.1, INSTALL), at_hand, &INSTALL, now) {
        Ok(Decision::Take(_)) => None,
        Ok(Decision::Same) => panic!("the same"),
        Err(refusal) => Some(refusal),
    }
}

#[test]
fn each_bound_of_the_decision() {
    const T: u64 = VERSION;
    const MAX: u64 = u64::MAX;
    let at = Duration::from_secs;
    let late = T + 1_382_400 + 300;
    let held = directory(T, T + 100, INSTALL);
    let held = Some(&held);

    // Each check: the last good second, and the first bad one.
    assert_eq!(decided((T + 300, T + 1), None, at(T)), None);
    let refused = decided((T + 301, T + 1), None, at(T));
    assert_eq!(refused, Some(Refusal::FromTheFuture));
    assert_eq!(decided((T + 1, T + 99), held, at(T)), None);
    let refused = decided((T - 1, T + 99), held, at(T));
    assert_eq!(refused, Some(Refusal::Older));
    let refused = decided((T, T + 99), held, at(T));
    assert_eq!(refused, Some(Refusal::Conflict));
    assert_eq!(decided((T, T + 1), None, at(T)), None);
    assert_eq!(decided((T, T), None, at(T)), Some(Refusal::Expired));
    assert_eq!(decided((T, late), None, at(T)), None);
    let refused = decided((T, late + 1), None, at(T));
    assert_eq!(refused, Some(Refusal::TooFarAhead));

    // A part of a second counts.
    let at_end = Duration::new(T, 999_999_999);
    assert_eq!(decided((T, T + 1), None, at_end), None);
    let before = Duration::new(T - 1, 999_999_999);
    let refused = decided((T + 300, T + 1), None, before);
    assert_eq!(refused, Some(Refusal::FromTheFuture));

    // A check and the next one fail together. `Older` and `Conflict` cannot: a version is not lower and equal.
    let other = directory(T + 301, T + 1, [7; 16]);
    let refused = decide(other, None, &INSTALL, at(T)).err();
    assert_eq!(refused, Some(Refusal::OtherInstall));
    // One that differs in the last byte alone.
    let mut near = INSTALL;
    near[15] ^= 1;
    let refused = decide(directory(T, T + 1, near), None, &INSTALL, at(T)).err();
    assert_eq!(refused, Some(Refusal::OtherInstall));
    let ahead = directory(T + 1_000, T + 2_000, INSTALL);
    let refused = decided((T + 301, T + 1), Some(&ahead), at(T));
    assert_eq!(refused, Some(Refusal::FromTheFuture));
    let refused = decided((T - 1, T), held, at(T));
    assert_eq!(refused, Some(Refusal::Older));
    let refused = decided((T, T), held, at(T));
    assert_eq!(refused, Some(Refusal::Conflict));

    // The ends of the numbers.
    for version in [0, T, MAX] {
        let refused = decided((version, MAX), None, at(MAX));
        assert_eq!(refused, Some(Refusal::FromTheFuture));
    }
    let refused = decided((T, T), None, at(MAX - 300));
    assert_eq!(refused, Some(Refusal::Expired));
    let refused = decided((MAX, MAX), None, at(MAX - 300));
    assert_eq!(refused, Some(Refusal::TooFarAhead));
    assert_eq!(decided((T, MAX), None, at(MAX - 1_382_700)), None);
    let refused = decided((MAX, T + 1), None, at(T));
    assert_eq!(refused, Some(Refusal::FromTheFuture));
    let refused = decided((T, MAX), None, at(T));
    assert_eq!(refused, Some(Refusal::TooFarAhead));
}

#[test]
fn an_equal_version() {
    let held = read_all(&example()).ok().unwrap();
    let held = Some(&held);
    let second = [example_part(), hex(SECOND_SIGNATURE)].concat();
    for same in [example(), second] {
        let read = || read_all(&same).ok().unwrap();
        let decision = decide(read(), held, &INSTALL, now(0));
        assert!(matches!(decision, Ok(Decision::Same)));
        let end = Duration::from_secs(EXPIRES_AT);
        let refused = decide(read(), held, &INSTALL, end).err();
        assert_eq!(refused, Some(Refusal::Expired));
    }
    // Another signed part of the same length, and one of another length.
    let domains = ["example.com", "example.net"];
    for (domains, rows) in [(&domains[..], &rows()[..]), (&DOMAINS, &rows()[..2])] {
        let other = read_all(&written(domains, rows).unwrap()).ok().unwrap();
        let refused = decide(other, held, &INSTALL, now(0)).err();
        assert_eq!(refused, Some(Refusal::Conflict));
    }
}

#[test]
fn an_expired_directory_still_sets_the_lowest_version() {
    const T: u64 = VERSION;
    let new = (T, T + 100);
    let expired = directory(T + 1, T + 2, INSTALL);
    let refused = decided(new, Some(&expired), now(50));
    assert_eq!(refused, Some(Refusal::Older));
    let ahead = directory(T + 9_999, T + 10_000, INSTALL);
    let refused = decided(new, Some(&ahead), now(0));
    assert_eq!(refused, Some(Refusal::Older));
    for version in [T, T + 1] {
        let of_another = directory(version, T + 200, [7; 16]);
        assert_eq!(decided(new, Some(&of_another), now(0)), None);
    }
}

/// `local`, `domain`, and the normal form or `None` for unknown.
fn table_of_addresses() -> Vec<(Vec<u8>, &'static str, Option<String>)> {
    let long = "a".repeat(242);
    let mut table = vec![
        (
            long.clone().into(),
            "example.com",
            Some(format!("{long}@example.com")),
        ),
        (format!("{long}a").into(), "example.com", None),
        (
            format!("{long}+{}", "b".repeat(300)).into(),
            "example.com",
            Some(format!("{long}@example.com")),
        ),
    ];
    for (local, domain, normal) in [
        ("alice", "example.com", Some("alice@example.com")),
        ("Alice+news", "Example.COM", Some("alice@example.com")),
        ("alice+", "example.com", Some("alice@example.com")),
        ("alice+a+b", "example.com", Some("alice@example.com")),
        ("+x", "example.com", None),
        ("+", "example.com", None),
        ("a b", "example.com", None),
        ("", "example.com", None),
        ("alice+\u{e9}", "example.com", None),
        ("alice+a b", "example.com", None),
        ("a.b", "example.com", Some("a.b@example.com")),
        ("ab", "example.com", Some("ab@example.com")),
        ("a..b", "example.com", Some("a..b@example.com")),
        (".a", "example.com", Some(".a@example.com")),
        ("a.", "example.com", Some("a.@example.com")),
        ("\"", "example.com", None),
        ("a@b", "example.com", None),
        ("a(b", "example.com", None),
        ("a\\b", "example.com", None),
        (
            "AZaz09!#$%&'*-/=?^_`{|}~",
            "example.org",
            Some("azaz09!#$%&'*-/=?^_`{|}~@example.org"),
        ),
        ("alice", "example.com.", None),
        ("alice", "sub.example.com", None),
        ("alice", "example.net", None),
        ("alice", "[192.0.2.1]", None),
        ("alice", "", None),
        ("alice", "example.co", None),
        ("alice", "xn--bcher-kva.example", None),
        ("alice", "b\u{fc}cher.example", None),
    ] {
        table.push((local.into(), domain, normal.map(Into::into)));
    }
    for byte in [0, 0x7f, 0x80] {
        table.push((vec![b'a', byte], "example.com", None));
    }
    // Every byte, alone and behind a `+`. The allowed ones are written out from SCR-088, decision 2.
    let allowed =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.!#$%&'*+-/=?^_`{|}~";
    for byte in 0..=u8::MAX {
        let good = allowed.contains(char::from(byte));
        let alone = char::from(byte).to_ascii_lowercase();
        table.push((
            vec![byte],
            "example.com",
            (good && byte != b'+').then(|| format!("{alone}@example.com")),
        ));
        table.push((
            [&b"alice+"[..], &[byte]].concat(),
            "example.com",
            good.then(|| "alice@example.com".into()),
        ));
    }
    table
}

/// The first lines of `vectors/address/mailbox.txt`.
const TABLE_HEADER: &str = "\
# dir_key: 0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d (disposable, SCR-088)
# install domains: example.com example.org
# fields, tab-separated: local part (hex), domain (hex), passes (has a normal form; the lookup finds its row) or unknown (refused for good), hmac_addr (hex) or -
";

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

/// The one writer of the file, so that no line of it is typed by hand.
#[test]
#[ignore = "writes vectors/address/mailbox.txt"]
fn print_the_table_of_addresses() {
    let mut out = TABLE_HEADER.to_owned();
    for (local, domain, _) in table_of_addresses() {
        let normal = normal_form(DOMAINS.into_iter(), &local, domain.as_bytes());
        let (word, key) = match normal {
            Some(address) => ("passes", to_hex(&hmac_addr(&DIR_KEY, &address))),
            None => ("unknown", "-".to_owned()),
        };
        let (local, domain) = (to_hex(&local), to_hex(domain.as_bytes()));
        writeln!(out, "{local}\t{domain}\t{word}\t{key}").unwrap();
    }
    std::fs::write(std::env::var_os("VECTORS_OUT").unwrap(), out).unwrap();
}

#[test]
fn the_table_of_addresses() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/address/mailbox.txt"
    );
    let file = std::fs::read_to_string(path).unwrap();
    // Split at LF alone, so that a CR or a lost last LF is a change.
    let lines: Vec<&str> = file
        .strip_prefix(TABLE_HEADER)
        .and_then(|cases| cases.strip_suffix('\n'))
        .unwrap()
        .split('\n')
        .collect();
    let table = table_of_addresses();
    assert_eq!(lines.len(), table.len(), "case lines");
    for ((local, domain, normal), line) in table.into_iter().zip(lines) {
        let name = format!("{:?} at {domain}", local.escape_ascii().to_string());
        let hmac_addr = |normal: &String| {
            // The formula of SCR-088, decision 2, with a key that `hmac` fills up itself.
            let input = [&b"inkfoldmail/v1/dir-hmac"[..], &lp(normal.as_bytes())].concat();
            let hmac = Hmac::<Sha256>::new_from_slice(&DIR_KEY).unwrap();
            hmac.chain_update(input).finalize().into_bytes().into()
        };
        let expected: Option<[u8; 32]> = normal.as_ref().map(hmac_addr);
        let word = if normal.is_some() {
            "passes"
        } else {
            "unknown"
        };
        let key = expected.map_or("-".to_owned(), |key| to_hex(&key));
        let case = [to_hex(&local), to_hex(domain.as_bytes()), word.into(), key].join("\t");
        assert_eq!(line, case, "{name}");
        // Both doors are asked with the halves of the file.
        let mut halves = line.split('\t').map(hex);
        let (local, domain) = (halves.next().unwrap(), halves.next().unwrap());
        let domain = domain.as_slice();

        // Neither door shows why an address with a `+` is unknown.
        let form = normal_form(DOMAINS.into_iter(), &local, domain);
        assert_eq!(form, normal.clone().map(String::into_bytes), "{name}");

        // The door of the edge: a Directory in which only this address has a row, and one in which it has none.
        let domains = DOMAINS.map(str::as_bytes);
        let fields = Fields::smallest().domains(&domains);
        let account = array(SECOND_ACCOUNT);
        let entry = [&expected.unwrap_or([0; 32])[..], &account].concat();
        let answer = fields
            .clone()
            .with(3, entry)
            .current()
            .find(&local, domain, now(0));
        let found = normal
            .as_ref()
            .map_or(Answer::Unknown, |_| Answer::Account(account));
        assert!(answer == found, "{name}");
        assert!(
            fields.current().find(&local, domain, now(0)) == Answer::Unknown,
            "{name}"
        );

        // The door for a row.
        let made = row_key(&DIR_KEY, &DOMAINS, &local, domain);
        let plus = local.contains(&b'+');
        assert_eq!(made, expected.filter(|_| !plus), "{name}");
    }
}

/// The rows and `dir_key` lie behind the names, so their place moves with the length of the names.
#[test]
fn the_lookup_finds_the_rows_behind_names_of_any_length() {
    for (count, length) in [(1, 2), (1, 252), (20, 2), (20, 252)] {
        let names = many_names(count, length);
        let names: Vec<_> = names.iter().map(String::as_str).collect();
        let account = |number: usize| [u8::try_from(number).unwrap() + 1; 16];
        let row = |(number, name): (usize, &&str)| Row {
            hmac_addr: row_key(&DIR_KEY, &names, b"a", name.as_bytes()).unwrap(),
            account: account(number),
        };
        let rows: Vec<_> = names.iter().enumerate().map(row).collect();
        let read = read_all(&written(&names, &rows).unwrap()).ok().unwrap();
        let Ok(Decision::Take(current)) = decide(read, None, &INSTALL, now(0)) else {
            panic!("not taken")
        };
        for (number, name) in names.iter().enumerate() {
            let find = |local| current.find(local, name.as_bytes(), now(0));
            let what = format!("name {number} of {count} with {length} bytes");
            assert!(find(b"a") == Answer::Account(account(number)), "{what}");
            assert!(find(b"b") == Answer::Unknown, "{what}");
        }
    }
}

#[test]
fn inv_6_an_expired_directory_answers_nothing() {
    let Ok(Decision::Take(current)) =
        decide(read_all(&example()).ok().unwrap(), None, &INSTALL, now(0))
    else {
        panic!("not taken")
    };
    let end = Duration::from_secs(EXPIRES_AT);
    let last = Duration::from_secs(EXPIRES_AT - 1);
    let find = |local: &[u8], now| current.find(local, b"example.com", now);
    assert!(find(b"alice", last) == Answer::Account(array(FIRST_ACCOUNT)));
    assert!(find(b"nobody", last) == Answer::Unknown);
    for local in [&b"alice"[..], b"nobody", b"a b"] {
        assert!(find(local, end) == Answer::Expired);
        assert!(find(local, Duration::MAX) == Answer::Expired);
    }
}

#[test]
fn inv_7_the_refusals_have_texts_of_their_own() {
    let texts = [
        Refusal::OverBudget,
        Refusal::WrongLabel,
        Refusal::TooShort,
        Refusal::NotSigned,
        Refusal::Malformed,
        Refusal::OtherInstall,
        Refusal::FromTheFuture,
        Refusal::Older,
        Refusal::Conflict,
        Refusal::Expired,
        Refusal::TooFarAhead,
    ]
    .map(|refusal| refusal.to_string());
    assert!(
        texts
            .iter()
            .all(|text| text.starts_with("the ") || text.starts_with("two "))
    );
    let different: std::collections::BTreeSet<_> = texts.iter().collect();
    assert_eq!(different.len(), texts.len());
}

/// Mostly addresses of the install, in any case and with any tag, and now and then any bytes.
fn a_mailbox() -> impl Strategy<Value = (Vec<u8>, Vec<u8>)> {
    let local = "[A-Za-z0-9.!#$%&'*/=?^_`{|}~-]{1,30}([+][a-z+.]{0,9})?";
    let domain = prop_oneof![Just("example.com"), Just("Example.ORG")];
    let good = (local, domain).prop_map(|(local, domain)| (local.into_bytes(), domain.into()));
    prop_oneof![
        9 => good,
        1 => (vec(any::<u8>(), 0..9), Just(b"example.com".to_vec())),
    ]
}

#[test]
fn the_normal_form_twice_is_the_normal_form_once() {
    let normal = |local: &[u8], domain: &[u8]| normal_form(DOMAINS.into_iter(), local, domain);
    let passed = core::cell::Cell::new(0);
    let config = ProptestConfig::default();
    let cases = config.cases;
    proptest!(config, |((local, domain) in a_mailbox())| {
        if let Some(once) = normal(&local, &domain) {
            passed.set(passed.get() + 1);
            let at = once.iter().rposition(|byte| *byte == b'@').unwrap();
            prop_assert_eq!(normal(&once[..at], &once[at + 1..]), Some(once));
        }
    });
    assert!(passed.get() > cases / 2, "{} of {cases}", passed.get());
}

proptest! {
    #[test]
    fn the_binary_search_finds_what_a_plain_search_finds(
        // Two letters at most, so that many of the addresses that are asked for have a row.
        accounts in btree_map("[a-e]{1,2}", any::<[u8; 16]>(), 1..25),
        others in vec("[a-e]{1,2}", 0..8),
    ) {
        let hmac_addr = |local: &str| {
            row_key(&DIR_KEY, &DOMAINS, local.as_bytes(), b"example.com").unwrap()
        };
        let rows: Vec<_> = accounts
            .iter()
            .map(|(local, account)| Row { hmac_addr: hmac_addr(local), account: *account })
            .collect();
        let read = read_all(&written(&DOMAINS, &rows).unwrap()).ok().unwrap();
        let Ok(Decision::Take(current)) = decide(read, None, &INSTALL, now(0)) else {
            panic!("not taken")
        };
        // Every row is asked for, so the first and the last too.
        for local in accounts.keys().chain(&others) {
            let wanted = hmac_addr(local);
            let plain = rows.iter().find(|row| row.hmac_addr == wanted);
            let plain = plain.map_or(Answer::Unknown, |row| Answer::Account(row.account));
            prop_assert!(current.find(local.as_bytes(), b"example.com", now(0)) == plain);
        }
    }
}

/// Test 1 of T02i: SCR-003, part a, decision 4, "The form of a name".
#[test]
fn the_form_of_a_new_domain_name() {
    let label = "a".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
    assert_eq!(longest.len(), 253);
    for name in [
        "example.org",
        "a.b",
        &longest,
        &format!("{label}.org"),
        "1.example",
        "a--b.example",
        "xn-a.example",
        "a.b1",
    ] {
        assert!(is_new_domain(name), "{name}");
    }
    for name in [
        "",
        "example",
        "example.",
        ".example",
        "a..example",
        &format!("{longest}a"),
        &format!("a{label}.org"),
        "Example.org",
        "-a.example",
        "a-.example",
        "xn--a.example",
        "a.xn--b",
        "a.xn--b.example",
        &format!("a.a{label}.org"),
        "example.org.",
        "a.-b",
        "a.b-",
        "a.1",
        "a_b.example",
        "a b.example",
        "bücher.example",
        "a.example\n",
    ] {
        assert!(!is_new_domain(name), "{name:?}");
    }
}

/// Every byte value once within a label. A byte above ASCII is taken as the letter of its number, since a text has no
/// such byte alone. A dot makes two labels of one, and both hold.
#[test]
fn each_byte_within_a_label_of_a_new_domain_name() {
    let allowed = b"abcdefghijklmnopqrstuvwxyz0123456789-.";
    for byte in 0..=255_u8 {
        let name = format!("a{}b.example", char::from(byte));
        assert_eq!(is_new_domain(&name), allowed.contains(&byte), "{byte}");
    }
}

proptest! {
    /// T02i, test 2: a name that a new domain may have is one that a Directory with it is read with.
    #[test]
    fn a_directory_with_a_new_domain_name_is_read(
        name in "([a-z0-9]([a-z0-9-]{0,8}[a-z0-9])?\\.){1,3}[a-z0-9-]{1,6}",
    ) {
        prop_assume!(is_new_domain(&name));
        let rows = [Row { hmac_addr: [1; 32], account: [2; 16] }];
        prop_assert!(read_all(&written(&[&name], &rows).unwrap()).is_ok());
    }
}

#[test]
fn has_domain_takes_a_whole_name_in_any_case() {
    let container = written(&DOMAINS, &rows()).unwrap();
    let Ok(Decision::Take(current)) =
        decide(read_all(&container).ok().unwrap(), None, &INSTALL, now(0))
    else {
        panic!("not taken");
    };
    for domain in ["example.com", "EXAMPLE.Com", "example.org", "Example.ORG"] {
        assert!(current.has_domain(domain.as_bytes()), "{domain}");
    }
    for domain in [
        "example.co",
        "xample.com",
        "example.comm",
        "aexample.com",
        "sub.example.com",
        "example.com.",
        "example.net",
        "[192.0.2.1]",
        "com",
        "",
    ] {
        assert!(!current.has_domain(domain.as_bytes()), "{domain}");
    }
}
