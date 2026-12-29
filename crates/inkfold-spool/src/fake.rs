//! A file system in memory that keeps two states: what a running program sees, and what a crash leaves.
//!
//! The rules for a crash, "each name alone" (task card T14, deliverable 6):
//! - a file that was not synced has any prefix of its bytes;
//! - each name in each directory is, on its own, in any state it had since that directory was last synced.
//!   So after a rename that was not synced, a file can be under both names or under neither;
//! - two names that survive a rename are links to one file: they show the same bytes.
//!
//! [`FakeFs::with_one_link`] has a worse rule for the last case (SCR-090).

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
    /// A removal frees the file, whatever other name it has.
    one_link: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    File(usize),
    Foreign,
}

#[derive(Default)]
struct State {
    /// The states of each name since its directory was last synced. The last one is what a program sees.
    names: BTreeMap<(Dir, String), Vec<Option<Place>>>,
    inodes: Vec<Inode>,
    devices: BTreeMap<Dir, u64>,
    operations: usize,
    faults: BTreeMap<usize, Fault>,
    before: BTreeMap<usize, Box<dyn FnOnce() + Send>>,
    error: Option<ErrorKind>,
    no_rename: Option<String>,
    crashed: bool,
    most_bytes: u64,
    syncs: usize,
    syncs_blocked: bool,
    sync_waits: bool,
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

    fn bytes(&self) -> u64 {
        let seen = self.names.values().map(|states| states.last().unwrap());
        seen.map(|place| match place {
            Some(Place::File(inode)) => self.inodes[*inode].bytes.len() as u64,
            _ => 0,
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
                        one_link: false,
                    });
                    Place::File(state.inodes.len() - 1)
                }
            };
            let key = (*dir, name.clone());
            state.names.insert(key, vec![Some(place)]);
        }
        drop(state);
        fs
    }

    /// The same, but a name in both directories is one file that counts one link: the removal of either name
    /// frees it, and the other then shows no bytes.
    pub(crate) fn with_one_link(disk: &Disk) -> Self {
        let fs = Self::new(disk);
        let mut state = fs.state();
        for (dir, name) in disk.keys().filter(|(dir, _)| *dir == Dir::Tmp) {
            let both = (state.seen(*dir, name), state.seen(Dir::Ready, name));
            if let (Some(tmp @ Place::File(inode)), Some(_)) = both {
                state.inodes[inode].one_link = true;
                state
                    .names
                    .insert((Dir::Ready, name.clone()), vec![Some(tmp)]);
            }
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

    /// Runs `act` right before the operation with this number, on the thread that makes it. `act` can use the
    /// file system: its own operations then come first and take the next numbers.
    pub(crate) fn before(&self, operation: usize, act: impl FnOnce() + Send + 'static) {
        self.state().before.insert(operation, Box::new(act));
    }

    /// The next rename of this name fails, and is not done.
    pub(crate) fn fail_rename(&self, name: &str) {
        self.state().no_rename = Some(name.to_owned());
    }

    /// The kind of every error that a fault gives from now on.
    pub(crate) fn set_error(&self, error: ErrorKind) {
        self.state().error = Some(error);
    }

    /// Whether the power went at a fault.
    pub(crate) fn crashed(&self) -> bool {
        self.state().crashed
    }

    pub(crate) fn set_device(&self, dir: Dir, device: Option<u64>) {
        let mut state = self.state();
        state.devices.remove(&dir);
        state.devices.extend(device.map(|device| (dir, device)));
    }

    pub(crate) fn operations(&self) -> usize {
        self.state().operations
    }

    /// The syncs of files and directories that succeeded.
    pub(crate) fn syncs(&self) -> usize {
        self.state().syncs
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
        let mut kept = BTreeMap::new();
        for (key, states) in &state.names {
            let node = match states[pick(states.len())] {
                None => continue,
                Some(Place::Foreign) => Node::Foreign,
                Some(Place::File(inode)) => {
                    let Inode { bytes, synced, .. } = &state.inodes[inode];
                    // Chosen once for each file, whatever the number of its names.
                    let kept = *kept
                        .entry(inode)
                        .or_insert_with(|| synced + pick(bytes.len() - synced + 1));
                    Node::File(bytes[..kept].to_vec())
                }
            };
            disk.insert(key.clone(), node);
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

    /// Changes the bytes of a file in `ready` in place, so that an open handle sees it too.
    pub(crate) fn change(&self, name: &str, act: impl FnOnce(&mut Vec<u8>)) {
        self.change_in(Dir::Ready, name, act);
    }

    pub(crate) fn change_in(&self, dir: Dir, name: &str, act: impl FnOnce(&mut Vec<u8>)) {
        let mut state = self.state();
        let Some(Place::File(inode)) = state.seen(dir, name) else {
            panic!("no such file");
        };
        let inode = &mut state.inodes[inode];
        act(&mut inode.bytes);
        inode.synced = inode.bytes.len();
    }

    fn operation<T>(&self, act: impl FnOnce(&mut State) -> io::Result<T>) -> io::Result<T> {
        let mut state = self.state();
        let number = state.operations;
        if let Some(before) = state.before.remove(&number) {
            drop(state);
            before();
            return self.operation(act);
        }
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
                let mut here = state
                    .names
                    .iter()
                    .filter(|((at, _), states)| *at == dir && states.last().unwrap().is_some());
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
                one_link: false,
            });
            let inode = state.inodes.len() - 1;
            state.set(dir, name, Some(Place::File(inode)));
            Ok(inode)
        })?;
        let fs = self.clone();
        Ok(Box::new(FakeFile { fs, inode }))
    }

    fn open(&self, dir: Dir, name: &str) -> io::Result<Box<dyn Read + Send>> {
        self.operation(|state| match state.seen(dir, name) {
            Some(Place::File(inode)) => {
                let fs = self.clone();
                Ok(Box::new(FakeReader { fs, inode, at: 0 }) as Box<dyn Read + Send>)
            }
            _ => Err(ErrorKind::NotFound.into()),
        })
    }

    fn publish(&self, name: &str) -> io::Result<()> {
        self.operation(|state| {
            if state.no_rename.take_if(|failing| failing == name).is_some() {
                return Err(ErrorKind::Other.into());
            }
            let ready = state.seen(Dir::Ready, name);
            assert!(ready.is_none(), "a rename replaces a file");
            let Some(place) = state.seen(Dir::Tmp, name) else {
                return Err(ErrorKind::NotFound.into());
            };
            state.set(Dir::Tmp, name, None);
            state.set(Dir::Ready, name, Some(place));
            Ok(())
        })
    }

    fn remove(&self, dir: Dir, name: &str) -> io::Result<()> {
        self.operation(|state| {
            let Some(place) = state.seen(dir, name) else {
                return Err(ErrorKind::NotFound.into());
            };
            if let Place::File(inode) = place
                && state.inodes[inode].one_link
            {
                state.inodes[inode].bytes.clear();
                state.inodes[inode].synced = 0;
            }
            state.set(dir, name, None);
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
const MOST_READ: usize = 50;

struct FakeReader {
    fs: FakeFs,
    inode: usize,
    at: usize,
}

impl Read for FakeReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.fs.operation(|state| {
            let left = state.inodes[self.inode].bytes.get(self.at..);
            let left = left.unwrap_or_default();
            let len = left.len().min(buffer.len()).min(MOST_READ);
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
            state.syncs += 1;
            Ok(())
        })
    }
}
