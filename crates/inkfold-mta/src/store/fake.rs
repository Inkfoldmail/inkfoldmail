//! A file system in memory that keeps two states: what a running program sees, and what a crash leaves. A copy of that
//! of `inkfold-spool` (SCR-097, O7), with the root, an append and a cut. `tests/model.rs` pins its rules.
//!
//! The rules for a crash, "each name alone" (SCR-042, change 3):
//! - a file that was not synced has any prefix of its bytes, and never less than what was synced before;
//! - a cut that was not synced can be undone, in part too. No text gives this: it is the harder reading;
//! - each name in each directory is, on its own, in any state it had since that directory was last synced.
//!   So after a rename that was not synced, a file can be under both names or under neither;
//! - two names that survive a rename are links to one file: they show the same bytes.
//!
//! [`FakeFs::with_one_link`] has a worse rule for the last case (SCR-090).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::{self, ErrorKind, Read};
use std::sync::{Arc, Mutex, MutexGuard};

use super::fs::{Dir, Entry, Fs, Names, Writable};

/// What is in one place on the disk.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Node {
    File(Vec<u8>),
    /// `tmp` or `ready`, in the root.
    Dir,
    Foreign,
}

pub(super) type Disk = BTreeMap<(Dir, String), Node>;

/// What happens at one operation instead of its success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fault {
    /// An error, and nothing was done.
    ErrorBefore,
    /// An error, although it was done.
    ErrorAfter,
    /// The power goes before it, or right after it. Every later operation fails.
    CrashBefore,
    CrashAfter,
}

impl Fault {
    pub(super) const ALL: [Self; 4] = [
        Self::ErrorBefore,
        Self::ErrorAfter,
        Self::CrashBefore,
        Self::CrashAfter,
    ];
}

/// A file apart from its name: a handle still reaches it after a rename.
struct Inode {
    bytes: Vec<u8>,
    /// What a cut that is not synced took away.
    cut_off: Vec<u8>,
    synced: usize,
    /// A removal frees the file, whatever other name it has.
    one_link: bool,
    /// A read from this byte on fails.
    unreadable_from: usize,
}

impl Inode {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            synced: bytes.len(),
            bytes,
            cut_off: Vec::new(),
            one_link: false,
            unreadable_from: usize::MAX,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    File(usize),
    Dir,
    Foreign,
}

#[derive(Default)]
struct State {
    /// The states of each name since its directory was last synced. The last one is what a program sees.
    names: BTreeMap<(Dir, String), Vec<Option<Place>>>,
    inodes: Vec<Inode>,
    /// The file system of a directory, if it is not the one of the others.
    devices: BTreeMap<Dir, u64>,
    operations: usize,
    faults: BTreeMap<usize, Fault>,
    error: Option<ErrorKind>,
    /// Names that a listing leaves out.
    unlisted: BTreeSet<String>,
    crashed: bool,
    syncs: usize,
}

impl State {
    fn set(&mut self, dir: Dir, name: &str, place: Option<Place>) {
        let key = (dir, name.to_owned());
        let states = self.names.entry(key).or_insert_with(|| vec![None]);
        states.retain(|state| *state != place);
        states.push(place);
    }

    fn seen(&self, dir: Dir, name: &str) -> Option<Place> {
        *self.names.get(&(dir, name.to_owned()))?.last().unwrap()
    }

    fn must_have(&self, dir: Dir) -> io::Result<()> {
        if dir == Dir::Root || self.seen(Dir::Root, dir.name()) == Some(Place::Dir) {
            return Ok(());
        }
        Err(ErrorKind::NotFound.into())
    }

    fn inode(&self, dir: Dir, name: &str) -> io::Result<usize> {
        match self.seen(dir, name) {
            Some(Place::File(inode)) => Ok(inode),
            _ => Err(ErrorKind::NotFound.into()),
        }
    }
}

/// Where a file in `tmp` goes.
fn target(name: &str) -> Dir {
    if name == "store" {
        Dir::Root
    } else {
        Dir::Ready
    }
}

/// Handles to one file system: a clone sees the same files.
#[derive(Clone, Default)]
pub(super) struct FakeFs(Arc<Mutex<State>>);

impl FakeFs {
    /// The file system after a start: what is on the disk is what a program sees.
    pub(super) fn new(disk: &Disk) -> Self {
        let fs = Self::default();
        let mut state = fs.state();
        for (key, node) in disk {
            let place = match node {
                Node::Foreign => Place::Foreign,
                Node::Dir => Place::Dir,
                Node::File(bytes) => {
                    state.inodes.push(Inode::new(bytes.clone()));
                    Place::File(state.inodes.len() - 1)
                }
            };
            state.names.insert(key.clone(), vec![Some(place)]);
        }
        drop(state);
        fs
    }

    /// The same, but a name with the same bytes in `tmp` and where it goes is one file that counts one link: the
    /// removal of either name frees it, and the other then shows no bytes. Other bytes are another file: a mark that
    /// was about to replace one.
    pub(super) fn with_one_link(disk: &Disk) -> Self {
        let fs = Self::new(disk);
        let mut state = fs.state();
        for ((dir, name), node) in disk {
            let to = (target(name), name.clone());
            if *dir == Dir::Tmp
                && disk.get(&to) == Some(node)
                && let Some(tmp @ Place::File(inode)) = state.seen(*dir, name)
            {
                state.inodes[inode].one_link = true;
                state.names.insert(to, vec![Some(tmp)]);
            }
        }
        drop(state);
        fs
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    /// The operation with this number, counted from 0, fails.
    pub(super) fn fail(&self, operation: usize, fault: Fault) {
        self.state().faults.insert(operation, fault);
    }

    /// The kind of every error that a fault gives from now on.
    pub(super) fn set_error(&self, error: ErrorKind) {
        self.state().error = Some(error);
    }

    /// Whether the power went at a fault.
    pub(super) fn crashed(&self) -> bool {
        self.state().crashed
    }

    pub(super) fn set_device(&self, dir: Dir, device: u64) {
        self.state().devices.insert(dir, device);
    }

    /// From now on a read of this file fails at this byte and behind it.
    pub(super) fn break_file(&self, dir: Dir, name: &str, from: usize) {
        let mut state = self.state();
        let inode = state.inode(dir, name).unwrap();
        state.inodes[inode].unreadable_from = from;
    }

    pub(super) fn hide_from_listings(&self, name: &str) {
        self.state().unlisted.insert(name.to_owned());
    }

    pub(super) fn operations(&self) -> usize {
        self.state().operations
    }

    /// The syncs of files and directories that succeeded.
    pub(super) fn syncs(&self) -> usize {
        self.state().syncs
    }

    /// What a program sees now.
    pub(super) fn live(&self) -> Disk {
        self.crash(|ways| ways - 1)
    }

    /// One state that a crash can leave now. `pick(n)` chooses one of `n` ways.
    pub(super) fn crash(&self, pick: impl FnMut(usize) -> usize) -> Disk {
        self.crash_among(pick, |ways| (0..ways).collect())
    }

    /// `prefixes(n)` are those of the `n` ways to keep the unsynced bytes of a file among which `pick` chooses.
    fn crash_among(
        &self,
        mut pick: impl FnMut(usize) -> usize,
        prefixes: impl Fn(usize) -> Vec<usize>,
    ) -> Disk {
        let state = self.state();
        let mut disk = Disk::new();
        let mut kept = BTreeMap::new();
        // The root comes first, so a directory that is lost takes what is in it along.
        for ((dir, name), states) in &state.names {
            if *dir != Dir::Root && !disk.contains_key(&(Dir::Root, dir.name().to_owned())) {
                continue;
            }
            let node = match states[pick(states.len())] {
                None => continue,
                Some(Place::Foreign) => Node::Foreign,
                Some(Place::Dir) => Node::Dir,
                Some(Place::File(inode)) => {
                    let file = &state.inodes[inode];
                    // Chosen once for each file, whatever the number of its names.
                    let bytes = kept.entry(inode).or_insert_with(|| {
                        let mut bytes = [&file.bytes[..], &file.cut_off].concat();
                        // The last way is what a program sees.
                        let ways = if file.cut_off.is_empty() {
                            prefixes(bytes.len() - file.synced + 1)
                        } else {
                            prefixes(bytes.len() - file.synced + 1)
                                .into_iter()
                                .rev()
                                .collect()
                        };
                        bytes.truncate(file.synced + ways[pick(ways.len())]);
                        bytes
                    });
                    Node::File(bytes.clone())
                }
            };
            disk.insert((*dir, name.clone()), node);
        }
        disk
    }

    /// Every state that a crash can leave now, but of the prefixes of a file only the two shortest, one in the middle
    /// and the two longest. Tests that cut a journal at every length stand beside this.
    pub(super) fn all_crashes(&self) -> BTreeSet<Disk> {
        let few = |ways: usize| {
            let few = [0, 1, ways / 2, ways.saturating_sub(2), ways - 1];
            let few: BTreeSet<usize> = few.into_iter().filter(|way| *way < ways).collect();
            few.into_iter().collect::<Vec<_>>()
        };
        let mut found = BTreeSet::new();
        // The choices of one crash with the number of ways of each, counted up like the digits of a number.
        let mut digits: Vec<(usize, usize)> = Vec::new();
        loop {
            let mut at = 0;
            let pick = |ways| {
                if at == digits.len() {
                    digits.push((0, ways));
                }
                at += 1;
                digits[at - 1].0
            };
            found.insert(self.crash_among(pick, few));
            while digits.pop_if(|(digit, ways)| *digit + 1 == *ways).is_some() {}
            match digits.last_mut() {
                Some((digit, _)) => *digit += 1,
                None => return found,
            }
        }
    }

    fn operation<T>(&self, act: impl FnOnce(&mut State) -> io::Result<T>) -> io::Result<T> {
        let mut state = self.state();
        let number = state.operations;
        state.operations += 1;
        if state.crashed {
            return Err(io::Error::other("the power is off"));
        }
        let fault = state.faults.get(&number).copied();
        if matches!(fault, Some(Fault::CrashBefore | Fault::CrashAfter)) {
            state.crashed = true;
        }
        let result = match fault {
            Some(Fault::ErrorBefore | Fault::CrashBefore) => None,
            _ => Some(act(&mut state)?),
        };
        match result {
            Some(value) if fault.is_none() => Ok(value),
            _ => Err(state.error.unwrap_or(ErrorKind::Other).into()),
        }
    }

    fn file(&self, inode: usize) -> Box<dyn Writable> {
        let fs = self.clone();
        Box::new(FakeFile { fs, inode })
    }
}

impl Fs for FakeFs {
    fn device(&self, dir: Dir) -> io::Result<Option<u64>> {
        self.operation(|state| {
            let there = state.must_have(dir).is_ok();
            Ok(there.then(|| state.devices.get(&dir).copied().unwrap_or(1)))
        })
    }

    fn make_dir(&self, dir: Dir) -> io::Result<()> {
        self.operation(|state| {
            if state.seen(Dir::Root, dir.name()).is_some() {
                return Err(ErrorKind::AlreadyExists.into());
            }
            state.set(Dir::Root, dir.name(), Some(Place::Dir));
            Ok(())
        })
    }

    /// Reads the directory by position while it changes, so a removal hides the name after it, as POSIX
    /// lets a real one do.
    fn list(&self, dir: Dir) -> io::Result<Names> {
        self.operation(|state| state.must_have(dir))?;
        let fs = self.clone();
        let mut position = 0;
        Ok(Box::new(std::iter::from_fn(move || {
            let next = fs.operation(|state| {
                let mut here = state.names.iter().filter(|((at, name), states)| {
                    *at == dir && states.last().unwrap().is_some() && !state.unlisted.contains(name)
                });
                Ok(here.nth(position).map(|((_, name), _)| name.into()))
            });
            position += 1;
            next.transpose()
        })))
    }

    fn stat(&self, dir: Dir, name: &OsStr) -> io::Result<Option<Entry>> {
        self.operation(|state| {
            let place = state.seen(dir, name.to_str().unwrap());
            Ok(place.map(|place| match place {
                Place::File(inode) => Entry::File(state.inodes[inode].bytes.len() as u64),
                Place::Dir | Place::Foreign => Entry::Other,
            }))
        })
    }

    fn create(&self, dir: Dir, name: &str) -> io::Result<Box<dyn Writable>> {
        let inode = self.operation(|state| {
            state.must_have(dir)?;
            if state.seen(dir, name).is_some() {
                return Err(ErrorKind::AlreadyExists.into());
            }
            state.inodes.push(Inode::new(Vec::new()));
            let inode = state.inodes.len() - 1;
            state.set(dir, name, Some(Place::File(inode)));
            Ok(inode)
        })?;
        Ok(self.file(inode))
    }

    fn append(&self, dir: Dir, name: &str) -> io::Result<Box<dyn Writable>> {
        let inode = self.operation(|state| state.inode(dir, name))?;
        Ok(self.file(inode))
    }

    fn open(&self, dir: Dir, name: &str) -> io::Result<Box<dyn Read + Send>> {
        let inode = self.operation(|state| state.inode(dir, name))?;
        let fs = self.clone();
        Ok(Box::new(FakeReader { fs, inode, at: 0 }))
    }

    fn rename(&self, name: &str, to: Dir) -> io::Result<()> {
        assert_eq!(to, target(name));
        self.operation(|state| {
            let place = Place::File(state.inode(Dir::Tmp, name)?);
            let replaces = state.seen(to, name).is_some();
            assert!(
                !replaces || name.ends_with(".vol"),
                "a rename replaces a file"
            );
            state.set(Dir::Tmp, name, None);
            state.set(to, name, Some(place));
            Ok(())
        })
    }

    fn remove(&self, dir: Dir, name: &str) -> io::Result<()> {
        self.operation(|state| {
            let inode = state.inode(dir, name)?;
            let file = &mut state.inodes[inode];
            if file.one_link {
                file.bytes.clear();
                file.synced = 0;
            }
            state.set(dir, name, None);
            Ok(())
        })
    }

    fn sync_dir(&self, dir: Dir) -> io::Result<()> {
        self.operation(|state| {
            state.must_have(dir)?;
            state.syncs += 1;
            state.names.retain(|(at, _), states| {
                if *at == dir {
                    states.drain(..states.len() - 1);
                }
                *states != [None]
            });
            Ok(())
        })
    }
}

/// The most bytes that one read gives, so that a reader has to go on after a short one.
const MOST_READ: usize = 100;

struct FakeReader {
    fs: FakeFs,
    inode: usize,
    at: usize,
}

impl Read for FakeReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.fs.operation(|state| {
            let file = &state.inodes[self.inode];
            let left = file.bytes.get(self.at..).unwrap_or_default();
            let len = left.len().min(buffer.len()).min(MOST_READ);
            if self.at + len > file.unreadable_from {
                return Err(io::Error::other("a bad sector"));
            }
            buffer[..len].copy_from_slice(&left[..len]);
            Ok(len)
        })?;
        self.at += read;
        Ok(read)
    }
}

struct FakeFile {
    fs: FakeFs,
    inode: usize,
}

impl Writable for FakeFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.fs.operation(|state| {
            let file = &mut state.inodes[self.inode];
            assert!(
                file.cut_off.is_empty(),
                "written behind a cut that was not synced"
            );
            file.bytes.extend(bytes);
            Ok(())
        })
    }

    fn cut(&mut self, len: u64) -> io::Result<()> {
        self.fs.operation(|state| {
            let file = &mut state.inodes[self.inode];
            let mut off = file.bytes.split_off(usize::try_from(len).unwrap());
            off.append(&mut file.cut_off);
            file.cut_off = off;
            file.synced = file.synced.min(file.bytes.len());
            Ok(())
        })
    }

    fn sync(&mut self) -> io::Result<()> {
        self.fs.operation(|state| {
            let file = &mut state.inodes[self.inode];
            file.synced = file.bytes.len();
            file.cut_off.clear();
            state.syncs += 1;
            Ok(())
        })
    }
}
