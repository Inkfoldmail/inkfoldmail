//! The tests over the fake file system. `tests/real_files.rs` runs the store over real files.

mod crash;
mod errors;
mod format;
mod message;
mod rules;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use crate::fake::{Disk, FakeFs, Node};
use crate::fs::Dir;
use crate::{Error, Name, Recovered, Spool, Taken, Writer};

const PLENTY: u64 = 1_000_000;

/// The record that a short name stands for. Such names keep their order.
fn name(stem: &str) -> Name {
    let mut delivery_id = [0; 16];
    delivery_id[..stem.len()].copy_from_slice(stem.as_bytes());
    Name::of(delivery_id, [0xa5; 16])
}

fn open(fs: &FakeFs, limit: u64) -> Result<(Spool, Recovered), Error> {
    Spool::recover(Box::new(fs.clone()), limit)
}

/// A spool that starts with nothing on the disk.
fn empty_spool(limit: u64) -> (FakeFs, Spool) {
    let fs = FakeFs::new(&Disk::new());
    let (spool, found) = open(&fs, limit).unwrap();
    assert_eq!(found, Recovered::default());
    (fs, spool)
}

/// `a.vsp` stands for the record `name("a")`. Any other ending stays as it is.
fn disk(files: &[(Dir, &str, &[u8])]) -> Disk {
    files
        .iter()
        .map(|(dir, file, bytes)| {
            let record = file.strip_suffix(".vsp").map(name);
            let file = record.as_ref().map_or(*file, Name::as_str);
            ((*dir, file.to_owned()), Node::File(bytes.to_vec()))
        })
        .collect()
}

fn store(spool: &Spool, stem: &str, bytes: &[u8]) -> Result<(), Error> {
    spool.create_raw(name(stem))?.write(bytes)?.commit()
}

fn listed(spool: &Spool) -> BTreeSet<Name> {
    spool.ready().unwrap().map(Result::unwrap).collect()
}

/// What a program sees now.
fn live(fs: &FakeFs) -> Disk {
    fs.crash(|ways| ways - 1)
}

/// What has to be true of a record at the next start.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Expect {
    Stored(Vec<u8>),
    /// Its call failed or did not return: it is there with every byte, or not at all.
    Maybe(Vec<u8>),
    Gone,
}

type Expected = BTreeMap<Name, Expect>;

#[derive(Clone, Copy, Debug)]
enum Call {
    Create,
    Write(&'static [u8]),
    Commit,
    DropWriter,
    Take,
    DropTaken,
    Remove,
}

/// A program that uses the spool, goes on after errors, and keeps book of what it was told.
struct Program<'a> {
    fs: &'a FakeFs,
    spool: &'a Spool,
    writers: BTreeMap<Name, (Writer<'a>, Vec<u8>)>,
    taken: BTreeMap<Name, Taken<'a>>,
    expected: Expected,
}

impl<'a> Program<'a> {
    fn new(fs: &'a FakeFs, spool: &'a Spool, expected: Expected) -> Self {
        Self {
            fs,
            spool,
            writers: BTreeMap::new(),
            taken: BTreeMap::new(),
            expected,
        }
    }

    /// Makes a call. One that makes no sense now, such as a commit without a writer, does nothing.
    fn call(&mut self, name: &Name, call: Call) {
        // Nobody keeps book after the power went: what was stored before has to be there.
        if self.fs.crashed() {
            return;
        }
        match call {
            Call::Create => {
                if let Ok(writer) = self.spool.create_raw(name.clone()) {
                    self.writers.insert(name.clone(), (writer, Vec::new()));
                }
            }
            Call::Write(piece) => {
                if let Some((writer, mut bytes)) = self.writers.remove(name)
                    && let Ok(writer) = writer.write(piece)
                {
                    bytes.extend(piece);
                    self.writers.insert(name.clone(), (writer, bytes));
                }
            }
            Call::Commit => {
                if let Some((writer, bytes)) = self.writers.remove(name) {
                    let expect = match writer.commit() {
                        Ok(()) => Expect::Stored(bytes),
                        Err(_) => Expect::Maybe(bytes),
                    };
                    self.expected.insert(name.clone(), expect);
                }
            }
            Call::DropWriter => drop(self.writers.remove(name)),
            Call::Take => {
                if let Ok(taken) = self.spool.take(name) {
                    let mut bytes = Vec::new();
                    let read = taken.open().map(|mut file| file.read_to_end(&mut bytes));
                    if matches!(read, Ok(Ok(_))) {
                        assert_eq!(taken.len(), bytes.len() as u64);
                        let (Expect::Stored(expected) | Expect::Maybe(expected)) =
                            &self.expected[name]
                        else {
                            panic!("a removed record came back");
                        };
                        assert_eq!(&bytes, expected);
                    }
                    let before = self.taken.insert(name.clone(), taken);
                    assert!(before.is_none(), "taken twice");
                }
            }
            Call::DropTaken => drop(self.taken.remove(name)),
            Call::Remove => {
                if let Some(taken) = self.taken.remove(name) {
                    let removed = taken.remove();
                    let expect = self.expected.get_mut(name).unwrap();
                    if removed.is_ok() {
                        *expect = Expect::Gone;
                    } else if let Expect::Stored(bytes) = expect {
                        *expect = Expect::Maybe(std::mem::take(bytes));
                    }
                }
            }
        }
    }
}

/// Opens the spool on what a crash left, and checks what card T14 lists under "After each of these".
fn check_start(left: &Disk, expected: &Expected, limit: u64) -> (FakeFs, Spool) {
    let fs = FakeFs::new(left);
    let (spool, _) = open(&fs, limit).unwrap();
    let found = live(&fs);
    // Recovery itself is on the disk: another crash changes nothing.
    assert_eq!(fs.all_crashes(), BTreeSet::from([found.clone()]));
    assert_eq!(spool.used_bytes().unwrap(), fs.bytes());

    let mut records = BTreeMap::new();
    for ((dir, name), node) in found {
        assert_eq!(dir, Dir::Ready, "{name} is not in ready");
        records.insert(Name::new(&name).unwrap(), node);
    }
    assert!(listed(&spool).iter().eq(records.keys()));
    for (name, expect) in expected {
        let context = name.as_str();
        match (expect, records.remove(name)) {
            (Expect::Stored(bytes), found) => {
                assert_eq!(
                    found,
                    Some(Node::File(bytes.clone())),
                    "{context}: lost or partial"
                );
            }
            (Expect::Maybe(bytes), Some(found)) => {
                assert_eq!(found, Node::File(bytes.clone()), "{context}: partial");
            }
            (Expect::Maybe(_) | Expect::Gone, None) => {}
            (Expect::Gone, Some(_)) => panic!("{context}: a removed record came back"),
        }
    }
    assert!(records.is_empty(), "never committed: {records:?}");
    (fs, spool)
}
