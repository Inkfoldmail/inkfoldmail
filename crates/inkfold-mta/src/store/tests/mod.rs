//! The tests over the fake file system. `tests/store_files.rs` runs the store over real files.

mod crash;
mod damage;
mod format;
mod making;
mod model;
mod rules;

use std::time::Duration;

use super::fake::{Disk, FakeFs, Fault, Node};
use super::journal::{encode_mark, encode_store};
use super::*;
use crate::queue::{Outcome, Report};
use format::run_of;

/// The time of every acceptance, and of a start unless a test says otherwise.
const NOW: u64 = 1_798_761_600;
const DAY: u64 = 86_400;
/// When the key ends.
const KEY_ENDS: u64 = NOW + 20 * DAY;
const STORE_NAME: [u8; 16] = [0xe0; 16];
const PARCEL: &[u8] = b"sealed";

const PLENTY: Limits = Limits {
    parcel_bytes: 1_000_000,
    account_parcel_bytes: 1_000_000,
    account_journals: 1_000,
    journal_bytes: 100_000_000,
    entries: 10_000,
    lines: MAX_LINES,
};

/// The submission that a letter stands for.
fn id(letter: char) -> Id {
    Id {
        submission: [u8::try_from(letter).unwrap(); 16],
        account: run_of(0xa0),
    }
}

fn name(number: u64, letter: char) -> FileName {
    let id = id(letter);
    FileName { number, id }
}

/// A key and its file, for a [`Disk`].
fn file(dir: Dir, name: FileName, kind: Kind, bytes: &[u8]) -> ((Dir, String), Node) {
    ((dir, name.file(kind)), Node::File(bytes.to_vec()))
}

/// A store with these files and no others.
fn disk(files: impl IntoIterator<Item = ((Dir, String), Node)>) -> Disk {
    let mut disk = Disk::from([
        ((Dir::Root, "ready".into()), Node::Dir),
        ((Dir::Root, "tmp".into()), Node::Dir),
        (
            (Dir::Root, "store".into()),
            Node::File(encode_store(STORE_NAME)),
        ),
    ]);
    disk.extend(files);
    disk
}

fn open(fs: &FakeFs) -> Result<(Store, Found), Error> {
    open_at(fs, NOW)
}

fn open_at(fs: &FakeFs, now: u64) -> Result<(Store, Found), Error> {
    start::start(Box::new(fs.clone()), PLENTY, now)
}

/// A store without a message.
fn empty() -> (FakeFs, Store) {
    let fs = FakeFs::new(&disk([]));
    let (store, _) = open(&fs).unwrap();
    (fs, store)
}

fn submit(id: Id) -> Submit {
    Submit {
        id,
        key_id: [0x4b; 32],
        size: u32::try_from(PARCEL.len()).unwrap(),
    }
}

/// Takes a message with two recipients.
fn take(store: &Store, id: Id) -> Result<u64, Error> {
    let (first, rest) = PARCEL.split_at(2);
    let writer = store.begin(&submit(id))?.write(first)?.write(rest)?;
    writer.finish()?.commit(2, KEY_ENDS, NOW)
}

/// The head that [`take`] writes.
fn head(name: FileName) -> Head {
    Head {
        name,
        key_id: [0x4b; 32],
        size: u32::try_from(PARCEL.len()).unwrap(),
        accepted: NOW,
        key_ends: KEY_ENDS,
        recipients: 2,
        parcel: *blake3::hash(PARCEL).as_bytes(),
    }
}

/// The bytes of a journal with these lines.
fn journal(name: FileName, lines: &[Line]) -> Vec<u8> {
    let mut journal = Journal::new(head(name)).unwrap();
    let mut bytes = journal.head.encode();
    for line in lines {
        let (next, line, _) = journal.with(line).unwrap();
        bytes.extend(line);
        journal = next;
    }
    bytes
}

fn attempted(seconds: u64, results: &[(u8, Outcome)]) -> Line {
    Line::Fact(Fact::Attempted {
        ended: Duration::from_secs(seconds),
        results: results.to_vec(),
    })
}

fn before_dot() -> Line {
    Line::BeforeDot(vec![0, 1])
}

fn both_delivered() -> Line {
    attempted(
        2,
        &[(0, Outcome::Delivered(250)), (1, Outcome::Delivered(250))],
    )
}

fn ended(end: End) -> Line {
    Line::Fact(Fact::Ended(end))
}

fn bounce(id: u8) -> Line {
    Line::Fact(Fact::Reserved {
        id: [id; 16],
        report: Report::Bounce(vec![1]),
    })
}

/// The lines of a message that was delivered and confirmed.
fn whole_life() -> Vec<Line> {
    vec![
        before_dot(),
        both_delivered(),
        ended(End::Delivered),
        Line::OutDone,
    ]
}

fn read_all(mut parcel: Parcel<'_>) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    let mut buffer = [0; 4];
    loop {
        match parcel.read(&mut buffer)? {
            0 => return Ok(bytes),
            read => bytes.extend(&buffer[..read]),
        }
    }
}

/// The journal of a submission, whatever its number, as a program sees it.
fn lines_on(disk: &Disk, id: Id) -> Option<Vec<Line>> {
    disk.iter().find_map(|((dir, text), node)| {
        let (name, kind) = FileName::parse(text.as_ref())?;
        let Node::File(bytes) = node else {
            return None;
        };
        let this = *dir == Dir::Ready && kind == Kind::Journal && name.id == id;
        this.then(|| {
            let len = bytes.len();
            let read = read_journal(&bytes[..], len as u64, &name, &mut Budget::new(len));
            read.ok().unwrap().lines
        })
    })
}
