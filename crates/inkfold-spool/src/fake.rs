//! A file system in memory that keeps two states: what a running program sees, and what a crash leaves.
//!
//! The rules for a crash (task card T14, deliverable 6):
//! - a file that was not synced has any prefix of its bytes;
//! - the operations on one name reach the disk in order, any number of the last ones is missing, but none
//!   that a sync of a directory it touched had covered;
//! - a rename is there as a whole or not at all;
//! - different files are independent of each other.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::{self, ErrorKind, Read};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use crate::fs::{Dir, Entry, Fs, Names, NewFile};

/// What is in one place on the disk.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Node {
    File(Vec<u8>),
    Foreign,
}

pub(crate) type Disk = BTreeMap<(Dir, String), Node>;

/// What happens at one operation instead of its success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// An error, and nothing was done.
    ErrorBefore,
    /// An error, although it was done.
    ErrorAfter,
    /// The power goes before it, or right after it. Every later operation fails.
    CrashBefore,
    CrashAfter,
}

impl Fault {
    pub(crate) const ALL: [Self; 4] = [
        Self::ErrorBefore,
        Self::ErrorAfter,
        Self::CrashBefore,
        Self::CrashAfter,
    ];
}

/// A file apart from its name: a handle still reaches it after a rename.
struct Inode {
    bytes: Vec<u8>,
    synced: usize,
}

#[derive(Clone, Copy)]
enum Place {
    File(usize),
    Foreign,
}

type Places = BTreeMap<Dir, Place>;

#[derive(Clone, Copy)]
enum Change {
    Create(Dir, Place),
    Rename(Dir, Dir),
    Remove(Dir),
}

impl Change {
    fn touches(self, dir: Dir) -> bool {
        match self {
            Self::Create(at, _) | Self::Remove(at) => at == dir,
            Self::Rename(from, to) => from == dir || to == dir,
        }
    }

    fn apply(self, places: &mut Places) {
        match self {
            Self::Create(at, place) => {
                places.insert(at, place);
            }
            Self::Rename(from, to) => {
                let place = places.remove(&from).unwrap();
                places.insert(to, place);
            }
            Self::Remove(at) => {
                places.remove(&at);
            }
        }
    }
}

/// The history of one name.
#[derive(Default)]
struct History {
    seen: Places,
    on_disk: Places,
    /// What `seen` has and `on_disk` may not have, in order.
    pending: Vec<Change>,
}

#[derive(Default)]
struct State {
    names: BTreeMap<String, History>,
    inodes: Vec<Inode>,
    devices: BTreeMap<Dir, u64>,
    operations: usize,
    faults: BTreeMap<usize, Fault>,
    error: Option<ErrorKind>,
    crashed: bool,
    most_bytes: u64,
    syncs_blocked: bool,
    sync_waits: bool,
}

impl State {
    fn change(&mut self, name: &str, change: Change) {
        let history = self.names.entry(name.to_owned()).or_default();
        change.apply(&mut history.seen);
        history.pending.push(change);
    }

    fn seen(&self, dir: Dir, name: &str) -> Option<Place> {
        self.names.get(name)?.seen.get(&dir).copied()
    }

    fn bytes(&self) -> u64 {
        let places = self.names.values().flat_map(|name| name.seen.values());
        places
            .map(|place| match place {
                Place::File(inode) => self.inodes[*inode].bytes.len() as u64,
                Place::Foreign => 0,
            })
            .sum()
    }
}

/// Handles to one file system: a clone sees the same files.
#[derive(Clone, Default)]
pub(crate) struct FakeFs(Arc<(Mutex<State>, Condvar)>);

impl FakeFs {
    /// The file system after a start: what is on the disk is what a program sees.
    pub(crate) fn new(disk: &Disk) -> Self {
        let fs = Self::default();
        let mut state = fs.state();
        state.devices = Dir::ALL.map(|dir| (dir, 1)).into();
        for ((dir, name), node) in disk {
            let place = match node {
                Node::Foreign => Place::Foreign,
                Node::File(bytes) => {
                    state.inodes.push(Inode {
                        bytes: bytes.clone(),
                        synced: bytes.len(),
                    });
                    Place::File(state.inodes.len() - 1)
                }
            };
            let history = state.names.entry(name.clone()).or_default();
            history.seen.insert(*dir, place);
            history.on_disk.insert(*dir, place);
        }
        drop(state);
        fs
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.0.lock().unwrap()
    }

    /// The operation with this number, counted from 0, fails.
    pub(crate) fn fail(&self, operation: usize, fault: Fault) {
        self.state().faults.insert(operation, fault);
    }

    /// The next operation fails with this kind of error.
    pub(crate) fn fail_next(&self, error: ErrorKind) {
        let mut state = self.state();
        state.error = Some(error);
        let next = state.operations;
        state.faults.insert(next, Fault::ErrorBefore);
    }

    pub(crate) fn set_device(&self, dir: Dir, device: Option<u64>) {
        let mut state = self.state();
        state.devices.remove(&dir);
        state.devices.extend(device.map(|device| (dir, device)));
    }

    pub(crate) fn operations(&self) -> usize {
        self.state().operations
    }

    /// The sum of the lengths of all files, now and at its highest.
    pub(crate) fn bytes(&self) -> u64 {
        self.state().bytes()
    }

    pub(crate) fn most_bytes(&self) -> u64 {
        self.state().most_bytes
    }

    pub(crate) fn forget_most_bytes(&self) {
        self.state().most_bytes = 0;
    }

    /// From now on a sync of a directory waits for [`FakeFs::let_sync_go`].
    pub(crate) fn block_syncs(&self) {
        self.state().syncs_blocked = true;
    }

    /// Whether a sync came to wait, in the ten seconds that this waits for it.
    pub(crate) fn a_sync_is_blocked(&self) -> bool {
        let limit = Duration::from_secs(10);
        let waiting = |state: &mut State| !state.sync_waits;
        let result = self.0.1.wait_timeout_while(self.state(), limit, waiting);
        !result.unwrap().1.timed_out()
    }

    pub(crate) fn let_sync_go(&self) {
        self.state().syncs_blocked = false;
        self.0.1.notify_all();
    }

    /// One state that a crash can leave now. `pick(n)` chooses one of `n` ways.
    pub(crate) fn crash(&self, mut pick: impl FnMut(usize) -> usize) -> Disk {
        let state = self.state();
        let mut disk = Disk::new();
        for (name, history) in &state.names {
            let mut places = history.on_disk.clone();
            let arrived = pick(history.pending.len() + 1);
            for change in &history.pending[..arrived] {
                change.apply(&mut places);
            }
            for (dir, place) in places {
                let node = match place {
                    Place::Foreign => Node::Foreign,
                    Place::File(inode) => {
                        let Inode { bytes, synced } = &state.inodes[inode];
                        let kept = synced + pick(bytes.len() - synced + 1);
                        Node::File(bytes[..kept].to_vec())
                    }
                };
                disk.insert((dir, name.clone()), node);
            }
        }
        disk
    }

    /// Every state that a crash can leave now.
    pub(crate) fn all_crashes(&self) -> BTreeSet<Disk> {
        let mut found = BTreeSet::new();
        // The choices of one crash with the number of ways of each, counted up like the digits of a number.
        let mut digits: Vec<(usize, usize)> = Vec::new();
        loop {
            let mut at = 0;
            found.insert(self.crash(|ways| {
                if at == digits.len() {
                    digits.push((0, ways));
                }
                at += 1;
                digits[at - 1].0
            }));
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
        state.most_bytes = state.most_bytes.max(state.bytes());
        match result {
            Some(value) if fault.is_none() => Ok(value),
            _ => Err(state.error.unwrap_or(ErrorKind::Other).into()),
        }
    }
}

impl Fs for FakeFs {
    fn device(&self, dir: Dir) -> io::Result<Option<u64>> {
        self.operation(|state| Ok(state.devices.get(&dir).copied()))
    }

    /// Reads the directory by position while it changes, so a removal hides the name after it, as POSIX
    /// lets a real one do.
    fn list(&self, dir: Dir) -> io::Result<Names> {
        self.operation(|_| Ok(()))?;
        let fs = self.clone();
        let mut position = 0;
        Ok(Box::new(std::iter::from_fn(move || {
            let next = fs.operation(|state| {
                let mut names = state.names.iter();
                let mut here = names
                    .by_ref()
                    .filter(|(_, name)| name.seen.contains_key(&dir));
                Ok(here.nth(position).map(|(name, _)| name.into()))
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
                Place::Foreign => Entry::Other,
            }))
        })
    }

    fn create(&self, dir: Dir, name: &str) -> io::Result<Box<dyn NewFile>> {
        let inode = self.operation(|state| {
            if state.seen(dir, name).is_some() {
                return Err(ErrorKind::AlreadyExists.into());
            }
            state.inodes.push(Inode {
                bytes: Vec::new(),
                synced: 0,
            });
            let inode = state.inodes.len() - 1;
            state.change(name, Change::Create(dir, Place::File(inode)));
            Ok(inode)
        })?;
        let fs = self.clone();
        Ok(Box::new(FakeFile { fs, inode }))
    }

    fn open(&self, dir: Dir, name: &str) -> io::Result<Box<dyn Read + Send>> {
        self.operation(|state| match state.seen(dir, name) {
            Some(Place::File(inode)) => {
                let bytes = state.inodes[inode].bytes.clone();
                Ok(Box::new(io::Cursor::new(bytes)) as Box<dyn Read + Send>)
            }
            _ => Err(ErrorKind::NotFound.into()),
        })
    }

    fn rename(&self, from: Dir, to: Dir, name: &str) -> io::Result<()> {
        self.operation(|state| {
            assert!(state.seen(to, name).is_none(), "a rename replaces a file");
            if state.seen(from, name).is_none() {
                return Err(ErrorKind::NotFound.into());
            }
            state.change(name, Change::Rename(from, to));
            Ok(())
        })
    }

    fn remove(&self, dir: Dir, name: &str) -> io::Result<()> {
        self.operation(|state| {
            if state.seen(dir, name).is_none() {
                return Err(ErrorKind::NotFound.into());
            }
            state.change(name, Change::Remove(dir));
            Ok(())
        })
    }

    fn sync_dir(&self, dir: Dir) -> io::Result<()> {
        let mut state = self.state();
        if state.syncs_blocked {
            state.sync_waits = true;
            self.0.1.notify_all();
        }
        let free = self.0.1.wait_while(state, |state| state.syncs_blocked);
        drop(free.unwrap());
        self.operation(|state| {
            for history in state.names.values_mut() {
                let last = history
                    .pending
                    .iter()
                    .rposition(|change| change.touches(dir));
                for change in history.pending.drain(..last.map_or(0, |last| last + 1)) {
                    change.apply(&mut history.on_disk);
                }
            }
            Ok(())
        })
    }
}

struct FakeFile {
    fs: FakeFs,
    inode: usize,
}

impl NewFile for FakeFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.fs.operation(|state| {
            state.inodes[self.inode].bytes.extend(bytes);
            Ok(())
        })
    }

    fn sync(&mut self) -> io::Result<()> {
        self.fs.operation(|state| {
            let inode = &mut state.inodes[self.inode];
            inode.synced = inode.bytes.len();
            Ok(())
        })
    }
}
