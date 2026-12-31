//! Crashes and failures at every step, on the model disk. The tests on real files are in `files.rs`.

use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::thread;

use proptest::collection::vec;
use proptest::prelude::*;

use super::model::{ModelDisk, Trouble, written};
use super::*;

const ACCOUNT: AccountUuid = AccountUuid([7; 16]);
const BLOBS: usize = 4;

/// 0 and 1 share both directories, 2 shares only `<aa>` with them, and 3 neither.
fn id(blob: usize) -> BlobId {
    let mut id = [9; 16];
    (id[0], id[1], id[15]) = [(0, 1, 0), (0, 1, 1), (0, 2, 0), (3, 1, 0)][blob];
    BlobId(id)
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Store(usize),
    Delete(usize),
    Sweep,
}

/// What the caller may rely on.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Status {
    /// Never committed, or a `delete` returned success.
    Absent,
    /// A `commit` or a `delete` was cut short.
    Unknown,
    /// `commit` returned success.
    Stored,
}

/// Gives a few bytes at a time, so that one blob takes several writes.
struct Slowly<'a>(&'a [u8]);

impl Read for Slowly<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = self.0.len().min(50);
        self.0.take(50).read(&mut buffer[..length])?;
        self.0 = &self.0[length..];
        Ok(length)
    }
}

/// One vault: its disk and what its caller knows.
#[derive(Clone)]
struct Run<'a> {
    disk: ModelDisk,
    contents: &'a [Vec<u8>],
    status: [Status; BLOBS],
}

impl<'a> Run<'a> {
    fn new(contents: &'a [Vec<u8>]) -> Self {
        let account = AccountPaths::new(Path::new("data"), ACCOUNT).account;
        Self {
            disk: ModelDisk::new(&account),
            contents,
            status: [Status::Absent; BLOBS],
        }
    }

    fn store(&self) -> FsBlobStore {
        FsBlobStore {
            data: PathBuf::from("data"),
            disk: Box::new(self.disk.clone()),
        }
    }

    /// Runs `ops` in a new process.
    fn process(&mut self, ops: &[Op], trouble: Trouble) {
        self.disk.restart(trouble);
        for op in ops {
            let first = self.disk.steps().len();
            let result = self.apply(*op);
            let steps = first..self.disk.steps().len();
            match trouble {
                // Also when tidying up fails as well: the first error is the one returned.
                Trouble::StopAt(at) | Trouble::FailAt(at) if steps.contains(&at) => {
                    assert_eq!(result, Err(StoreError::NoSpace), "{op:?}");
                }
                Trouble::StopAt(at) if at < first => {
                    assert_eq!(result, Err(StoreError::Disk(ErrorKind::Other)), "{op:?}");
                }
                _ if matches!(op, Op::Store(_)) => {
                    assert!(
                        matches!(result, Ok(()) | Err(StoreError::BlobExists)),
                        "{result:?}"
                    );
                }
                _ => assert_eq!(result, Ok(()), "{op:?}"),
            }
        }
    }

    fn apply(&mut self, op: Op) -> Result<(), StoreError> {
        let store = self.store();
        match op {
            Op::Store(blob) => {
                let data = &self.contents[blob];
                store.put_tmp(
                    ACCOUNT,
                    id(blob),
                    &mut Slowly(data),
                    &mut Budget::new(data.len()),
                )?;
                let result = store.commit(ACCOUNT, id(blob));
                let status = &mut self.status[blob];
                match result {
                    Ok(()) => {
                        assert_ne!(*status, Status::Stored, "a commit replaced a blob");
                        *status = Status::Stored;
                    }
                    Err(StoreError::BlobExists) => assert_ne!(*status, Status::Absent),
                    Err(_) if *status == Status::Absent => *status = Status::Unknown,
                    Err(_) => {}
                }
                result
            }
            Op::Delete(blob) => {
                let result = store.delete(ACCOUNT, id(blob));
                let status = &mut self.status[blob];
                if result.is_ok() {
                    *status = Status::Absent;
                } else if *status != Status::Absent {
                    *status = Status::Unknown;
                }
                result
            }
            Op::Sweep => self.sweep(),
        }
    }

    /// One hour after every file was written.
    fn sweep(&self) -> Result<(), StoreError> {
        let store = self.store();
        let mut drop_unused = |b| {
            if (0..BLOBS).any(|blob| id(blob) == b && self.status[blob] == Status::Stored) {
                return Ok(false);
            }
            store.delete(ACCOUNT, b).map(|()| true)
        };
        store
            .sweep(ACCOUNT, written() + LEFTOVER_AGE, &mut drop_unused)
            .map(|_| ())
    }

    fn power_cut(&self, pick: impl FnMut(usize) -> usize) -> Self {
        Self {
            disk: self.disk.power_cut(pick),
            ..self.clone()
        }
    }

    /// Whether every blob is as the caller was told, and never a part.
    fn check(&self) -> Result<(), String> {
        for (blob, status) in self.status.iter().enumerate() {
            let found = match self.store().get(ACCOUNT, id(blob)) {
                Ok(mut reader) => {
                    let mut data = Vec::new();
                    reader.1.read_to_end(&mut data).unwrap();
                    assert_eq!(reader.0, data.len() as u64);
                    if data != self.contents[blob] {
                        return Err(format!("blob {blob}, {status:?}, is damaged"));
                    }
                    true
                }
                Err(StoreError::NoSuchBlob) => false,
                Err(error) => return Err(format!("blob {blob}: {error}")),
            };
            if *status != Status::Unknown && found != (*status == Status::Stored) {
                return Err(format!("blob {blob} is {status:?}, and found: {found}"));
            }
        }
        Ok(())
    }

    /// `check`, then a sweep that has to leave exactly the stored blobs.
    fn check_and_sweep(&self) {
        self.check().unwrap();
        self.disk.restart(Trouble::None);
        self.sweep().unwrap();
        self.check().unwrap();
        let account = AccountPaths::new(Path::new("data"), ACCOUNT);
        let stored = (0..BLOBS).filter(|blob| self.status[*blob] == Status::Stored);
        let mut stored: Vec<_> = stored.map(|blob| account.blob(id(blob)).file).collect();
        stored.sort();
        assert_eq!(self.disk.files(), stored);
    }
}

fn contents() -> Vec<Vec<u8>> {
    (1..=4).map(|blob| vec![blob; 120]).collect()
}

fn ops() -> impl Strategy<Value = Vec<Op>> {
    let op = prop_oneof![
        3 => (0..BLOBS).prop_map(Op::Store),
        2 => (0..BLOBS).prop_map(Op::Delete),
        1 => Just(Op::Sweep),
    ];
    vec(op, 1..6)
}

/// Some process dies at `death`. The next one meets `trouble` at each of its steps in turn, and then the
/// power goes. A last process looks at what is left.
fn at_every_step(
    (before, death): (&[Op], usize),
    after: &[Op],
    trouble: fn(usize) -> Trouble,
    contents: &[Vec<u8>],
    survives: &[u8],
) {
    let mut first = Run::new(contents);
    first.process(before, Trouble::StopAt(death));
    first.disk.restart(Trouble::None);
    first.check().unwrap();
    for at in 0.. {
        let mut run = Run {
            disk: first.disk.copy(),
            ..first.clone()
        };
        run.process(after, trouble(at));
        let reached = at < run.disk.steps().len();
        run.disk.restart(Trouble::None);
        run.check().unwrap();
        let mut choices = survives.iter().cycle();
        run.power_cut(|n| usize::from(*choices.next().unwrap()) % n)
            .check_and_sweep();
        run.check_and_sweep();
        if !reached {
            break; // the last round ran without any trouble
        }
    }
}

proptest! {
    #[test]
    fn a_crash_at_every_step_leaves_whole_blobs_or_leftovers(
        before in ops(),
        death in 0..80_usize,
        after in ops(),
        contents in vec(vec(1..=u8::MAX, 0..200), BLOBS),
        survives in vec(any::<u8>(), 1..64),
    ) {
        at_every_step((&before, death), &after, Trouble::StopAt, &contents, &survives);
    }

    #[test]
    fn a_failure_at_every_step_leaves_whole_blobs_or_leftovers(
        before in ops(),
        death in 0..80_usize,
        after in ops(),
        contents in vec(vec(1..=u8::MAX, 0..200), BLOBS),
        survives in vec(any::<u8>(), 1..64),
    ) {
        at_every_step((&before, death), &after, Trouble::FailAt, &contents, &survives);
    }
}

/// Leaves out one sync at a time and cuts the power: each time a promise is broken.
#[test]
fn every_sync_is_needed() {
    let contents = contents();
    let after_a_lie = |ops: &[Op], at| {
        let mut run = Run::new(&contents);
        run.process(ops, Trouble::LieAt(at));
        let steps = run.disk.steps();
        (run.power_cut(|_| 0).check(), steps)
    };
    let (kept, steps) = after_a_lie(&[Op::Store(0)], usize::MAX);
    kept.unwrap();
    let syncs = |steps: &[&str]| -> Vec<_> {
        (0..steps.len())
            .filter(|at| steps[*at].starts_with("sync"))
            .collect()
    };
    assert_eq!(syncs(&steps).len(), 5);
    for at in syncs(&steps) {
        assert!(
            after_a_lie(&[Op::Store(0)], at).0.is_err(),
            "step {at} of {steps:?}"
        );
    }

    let (kept, steps) = after_a_lie(&[Op::Store(0), Op::Delete(0)], usize::MAX);
    kept.unwrap();
    assert_eq!(syncs(&steps).len(), 6);
    let last = syncs(&steps)[5];
    assert!(after_a_lie(&[Op::Store(0), Op::Delete(0)], last).0.is_err());
}

/// A process dies at each step, without a power cut. What the next one is told is true all the same,
/// although it finds directories, and a deletion, that nobody synced.
#[test]
fn a_new_process_does_not_trust_what_a_dead_one_left() {
    let contents = contents();
    for (before, after) in [
        (vec![Op::Store(0)], Op::Store(1)),
        (vec![Op::Store(0)], Op::Store(2)),
        (vec![Op::Store(0), Op::Delete(0)], Op::Delete(0)),
    ] {
        for death in 0..40 {
            let mut run = Run::new(&contents);
            run.process(&before, Trouble::StopAt(death));
            run.process(&[after], Trouble::None);
            run.power_cut(|_| 0).check_and_sweep();
        }
    }
}

#[test]
fn a_failed_write_keeps_no_temporary_file() {
    let contents = contents();
    for at in 0.. {
        let run = Run::new(&contents);
        run.disk.restart(Trouble::FailAt(at));
        let budget = &mut Budget::new(1000);
        let result = run
            .store()
            .put_tmp(ACCOUNT, id(0), &mut Slowly(&contents[0]), budget);
        if result.is_ok() {
            assert_eq!(
                at, 9,
                "2 looks, at the account and at `blobs`, 2 directories, 1 file, 3 writes and 1 sync"
            );
            break;
        }
        assert_eq!(result, Err(StoreError::NoSpace));
        assert_eq!(run.disk.files(), Vec::<PathBuf>::new(), "step {at}");
    }
}

/// Every thread commits every blob, also one whose temporary file another thread wrote.
#[test]
fn no_commit_replaces_a_blob() {
    let contents = contents();
    let run = Run::new(&contents);
    let commit_all = || {
        let store = run.store();
        for blob in 0..500_u128 {
            let b = BlobId(blob.to_be_bytes());
            for _ in 0..2 {
                store
                    .put_tmp(ACCOUNT, b, &mut Slowly(b"blob"), &mut Budget::new(4))
                    .ok();
                store.commit(ACCOUNT, b).ok();
            }
        }
    };
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(commit_all);
        }
    });
    assert_eq!(run.disk.replaced(), 0);
}
