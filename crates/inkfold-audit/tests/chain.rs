#![forbid(unsafe_code)]
//! The step, the check and the comparison, through the public interface.

use inkfold_audit::{Arrived, Error, Head, StoredLink};

/// The head the tests start from. A value chosen here, **not a rule for the start of a chain**: the spec
/// gives none (O-38).
const START: Head = Head {
    seq: 0,
    hash: [7; 32],
};

/// A row of the table `audit`, owned so that a test can damage it.
#[derive(Clone)]
struct Row {
    seq: u64,
    prev_hash: Vec<u8>,
    entry: Vec<u8>,
    hash: Vec<u8>,
}

/// The rows that a caller would store for `entries` after `head`.
fn rows(mut head: Head, entries: &[&[u8]]) -> Vec<Row> {
    let mut rows = Vec::new();
    for entry in entries {
        let Ok(next) = head.next(entry) else {
            unreachable!("the test chains are short")
        };
        rows.push(Row {
            seq: next.seq,
            prev_hash: head.hash.to_vec(),
            entry: entry.to_vec(),
            hash: next.hash.to_vec(),
        });
        head = next;
    }
    rows
}

/// Checks the rows in order, as a caller does. An error comes with the index of its row.
fn check(rows: &[Row]) -> Result<Head, (usize, Error)> {
    let mut head = START;
    for (index, row) in rows.iter().enumerate() {
        let link = StoredLink {
            seq: row.seq,
            prev_hash: &row.prev_hash,
            entry: &row.entry,
            hash: &row.hash,
        };
        head = head.check(&link).map_err(|error| (index, error))?;
    }
    Ok(head)
}

fn four() -> Vec<Row> {
    rows(START, &[b"one", b"two", b"three", b"four"])
}

/// Numbers the rows again from 1, as someone who hides a change would.
fn renumber(rows: &mut [Row]) {
    for (row, seq) in rows.iter_mut().zip(1..) {
        row.seq = seq;
    }
}

fn hex(hash: [u8; 32]) -> String {
    hash.iter()
        .fold(String::new(), |text, byte| text + &format!("{byte:02x}"))
}

/// The two-block message of the SHA-256 examples for FIPS 180, 56 bytes: the first 32 stand for the previous
/// hash and the other 24 for the entry. Also:
/// `printf abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq | openssl dgst -sha256`
#[test]
fn the_step_gives_the_published_digest() {
    let head = Head {
        seq: 41,
        hash: *b"abcdbcdecdefdefgefghfghighijhijk",
    };
    let next = head.next(b"ijkljklmklmnlmnomnopnopq").unwrap();
    assert_eq!(next.seq, 42);
    assert_eq!(
        hex(next.hash),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

/// The values are from `openssl` and `xxd`:
///
/// ```sh
/// h1=$( (printf '07%.0s' $(seq 32) | xxd -r -p; printf abc) | openssl dgst -sha256 -r | cut -d' ' -f1)
/// h2=$( printf $h1 | xxd -r -p | openssl dgst -sha256 -r | cut -d' ' -f1)
/// h3=$( (printf $h2 | xxd -r -p; printf third) | openssl dgst -sha256 -r | cut -d' ' -f1)
/// ```
#[test]
fn three_links_give_the_digests_of_openssl() {
    let first = START.next(b"abc").unwrap();
    let second = first.next(b"").unwrap();
    let third = second.next(b"third").unwrap();
    assert_eq!(
        [first, second, third].map(|head| (head.seq, hex(head.hash))),
        [
            (
                1,
                "77525b4491b1cdd015078c4a11afdb1106eccba29b32262bd4f3d8873dc3c3d0".to_owned()
            ),
            (
                2,
                "2633f0f88dc4a679b2a450f038c552eb7f76e0806485a604c88e26267ed9ab00".to_owned()
            ),
            (
                3,
                "61bf0e46af90e97c34a2ec40468726bcc764dc9cd92dd85fe70aefdc96aee18c".to_owned()
            ),
        ]
    );
}

#[test]
fn seq_ends_at_its_largest_value_and_never_wraps() {
    let below = Head {
        seq: u64::MAX - 1,
        ..START
    };
    let last = below.next(b"last").unwrap();
    assert_eq!(last.seq, u64::MAX);
    assert_eq!(last.next(b"more"), Err(Error::SeqExhausted));

    for seq in [0, u64::MAX] {
        let link = StoredLink {
            seq,
            prev_hash: &last.hash,
            entry: b"more",
            hash: &[0; 32],
        };
        assert_eq!(last.check(&link), Err(Error::SeqExhausted));
    }
}

#[test]
fn a_whole_chain_checks_and_gives_its_head() {
    let rows = four();
    let head = check(&rows).unwrap();
    assert_eq!(head.seq, 4);
    assert_eq!(head.hash.as_slice(), rows[3].hash);
}

#[test]
fn one_changed_bit_is_refused() {
    let change = |field: fn(&mut Row) -> &mut Vec<u8>| {
        let mut rows = four();
        field(&mut rows[1])[0] ^= 1;
        check(&rows)
    };
    assert_eq!(change(|row| &mut row.entry), Err((1, Error::WrongHash)));
    assert_eq!(change(|row| &mut row.hash), Err((1, Error::WrongHash)));
    assert_eq!(
        change(|row| &mut row.prev_hash),
        Err((1, Error::WrongPrevHash))
    );
}

#[test]
fn a_removed_entry_is_refused() {
    let mut rows = four();
    rows.remove(1);
    assert_eq!(check(&rows), Err((1, Error::WrongSeq)));
    renumber(&mut rows);
    assert_eq!(check(&rows), Err((1, Error::WrongPrevHash)));
}

#[test]
fn two_swapped_entries_are_refused() {
    let mut rows = four();
    rows.swap(1, 2);
    assert_eq!(check(&rows), Err((1, Error::WrongSeq)));
    renumber(&mut rows);
    assert_eq!(check(&rows), Err((1, Error::WrongPrevHash)));

    // Only the entries change places, and the hashes stay.
    let mut rows = four();
    let second = rows[1].entry.clone();
    rows[1].entry = std::mem::replace(&mut rows[2].entry, second);
    assert_eq!(check(&rows), Err((1, Error::WrongHash)));
}

/// The new row is a right link after the first one, so the row behind it shows the change.
#[test]
fn an_inserted_entry_is_refused() {
    let mut inserted = rows(START, &[b"one", b"new"]);
    inserted.extend_from_slice(&four()[1..]);
    assert_eq!(check(&inserted), Err((2, Error::WrongSeq)));
    renumber(&mut inserted);
    assert_eq!(check(&inserted), Err((2, Error::WrongPrevHash)));
}

#[test]
fn a_skipped_and_a_repeated_seq_are_refused() {
    for seq in [1, 3] {
        let mut rows = four();
        rows[1].seq = seq;
        assert_eq!(check(&rows), Err((1, Error::WrongSeq)));
    }
}

#[test]
fn a_hash_of_another_length_is_refused() {
    for length in [0, 31, 33] {
        let mut rows = four();
        rows[1].hash.resize(length, 0);
        assert_eq!(check(&rows), Err((1, Error::WrongHash)));

        let mut rows = four();
        rows[1].prev_hash.resize(length, 0);
        assert_eq!(check(&rows), Err((1, Error::WrongPrevHash)));
    }
}

#[test]
fn one_bit_in_the_last_byte_of_a_hash_counts() {
    let mut rows = four();
    let kept = check(&rows).unwrap();
    let mut other = kept;
    other.hash[31] ^= 1;
    assert_eq!(kept.compare(&other), Arrived::Fork);

    rows[3].hash[31] ^= 1;
    assert_eq!(check(&rows), Err((3, Error::WrongHash)));
}

/// The order that the documentation of `Error` gives.
#[test]
fn the_first_of_several_faults_is_reported() {
    let mut rows = four();
    rows[1].hash.clear();
    rows[1].prev_hash.clear();
    assert_eq!(check(&rows), Err((1, Error::WrongPrevHash)));
    rows[1].seq = 9;
    assert_eq!(check(&rows), Err((1, Error::WrongSeq)));
}

/// The check passes for a chain rewritten from the middle, and for one cut short. A head kept elsewhere
/// shows both, but not a rewritten chain that grew.
#[test]
fn a_kept_head_shows_what_the_check_cannot() {
    let kept = check(&four()).unwrap();
    assert_eq!(kept.compare(&kept), Arrived::Same);

    let rewritten = check(&rows(START, &[b"one", b"TWO", b"three", b"four"])).unwrap();
    assert_eq!(kept.compare(&rewritten), Arrived::Fork);

    let cut = check(&four()[..3]).unwrap();
    assert_eq!(kept.compare(&cut), Arrived::Behind);
    assert_eq!(cut.compare(&kept), Arrived::Ahead);

    let grown = rewritten.next(b"five").unwrap();
    assert_eq!(kept.compare(&grown), Arrived::Ahead);
}

/// Compiles only while `StoredLink`, which holds the entry, has neither `Debug` nor `Display`: with one of
/// them, two implementations fit and the compiler cannot choose `_`.
const _: bool = {
    trait Silent<Which> {
        const OK: bool = true;
    }
    impl<T> Silent<()> for T {}
    impl<T: std::fmt::Debug> Silent<u8> for T {}
    impl<T: std::fmt::Display> Silent<u16> for T {}
    <StoredLink<'static> as Silent<_>>::OK
};

#[test]
fn inv_7_no_text_shows_an_entry() {
    let marker = "alice@example.org";
    let head = START.next(marker.as_bytes()).unwrap();
    let texts = [
        (Error::SeqExhausted, "the chain cannot grow further"),
        (
            Error::WrongSeq,
            "the number of the entry is not the next one",
        ),
        (
            Error::WrongPrevHash,
            "the previous hash is not that of the head",
        ),
        (Error::WrongHash, "the hash does not match the entry"),
    ];
    for (error, text) in texts {
        assert_eq!(error.to_string(), text);
    }

    let link = StoredLink {
        seq: 1,
        prev_hash: &START.hash,
        entry: marker.as_bytes(),
        hash: &[0; 32],
    };
    let error = START.check(&link).unwrap_err();
    let shown = format!("{head:?} {error:?} {error} {:?}", START.compare(&head));
    assert!(!shown.contains(marker));
    // A slice of bytes is printed as numbers.
    let numbers = format!("{:?}", marker.as_bytes());
    assert!(!shown.contains(numbers.trim_matches(['[', ']'])));
}
