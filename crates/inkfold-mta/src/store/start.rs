//! What a start does (SCR-097, section 4), and the operator's mark.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

use super::fs::{Dir, Entry, Fs, StdFs};
use super::journal::{
    HEAD, JOURNAL_MAGIC, MARK, MARK_MAGIC, MAX_JOURNAL, Progress, START, encode_mark, read_mark,
    read_start,
};
use super::make::check_store;
use super::{
    Budget, Error, FileName, Head, Id, Kind, Limits, Line, Record, State, Store, Stored,
    StoredFile, Submission, Unread, read_journal, sync_journal, write_new,
};
use crate::queue::Fact;

/// What [`Store::open`] found.
#[derive(Debug, Default)]
pub struct Found {
    /// The submissions that have not ended, in the order of their numbers.
    pub waiting: Vec<Waiting>,
    /// Torn lines that were cut off. Nobody was told of any of them.
    pub cut: u64,
    /// Damaged journals that got a mark now.
    pub marked: u64,
    /// Those of `marked` in which the last whole line has a wrong hash. For the operator: a disk that breaks the
    /// store's model of a power cut leaves such lines.
    pub bad_last_lines: u64,
    /// Parcels whose journal is gone, which got a mark now.
    pub journals_gone: u64,
    /// Damaged marks that were replaced, with the present time.
    pub marks_replaced: u64,
    /// Files removed from `tmp`, with those of the same name in `ready`: none of them was accepted.
    pub removed: u64,
    /// Parcels removed from `ready`: of a submission that has ended, or that was never accepted.
    pub parcels_removed: u64,
    /// Entries of `tmp` that are not the store's. They are left alone.
    pub foreign: u64,
}

/// A submission that has not ended. Its journal was synced after it was read, so the next step may rest on it.
pub struct Waiting {
    pub head: Head,
    /// For [`crate::queue::Queue::apply`], in this order.
    pub facts: Vec<Fact>,
    /// The recipients of a transaction whose final dot may have been sent, and that has no result. The caller records
    /// "no answer" for them, at the present age, before anything else.
    pub before_dot: Vec<u8>,
}

/// Without a field, as [`Head`].
impl fmt::Debug for Waiting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Waiting(..)")
    }
}

/// The files of one submission in `ready`, with their lengths.
#[derive(Clone, Copy, Default)]
struct Files {
    number: u64,
    parcel: Option<u64>,
    journal: Option<u64>,
    mark: Option<u64>,
}

impl Files {
    fn of(&mut self, kind: Kind) -> &mut Option<u64> {
        match kind {
            Kind::Parcel => &mut self.parcel,
            Kind::Journal => &mut self.journal,
            Kind::Mark => &mut self.mark,
        }
    }
}

type Listed = BTreeMap<Id, Files>;

pub(super) fn start(fs: Box<dyn Fs>, limits: Limits, now: u64) -> Result<(Store, Found), Error> {
    let name = check_store(&*fs)?;
    let mut listed = list_ready(&*fs, limits.entries)?;
    look_at_versions(&*fs, &listed)?;

    // Until here nothing was changed.
    let mut found = Found::default();
    clean_tmp(&*fs, &mut listed, &mut found)?;
    let mut submissions = BTreeMap::new();
    for (id, files) in &listed {
        let name = FileName {
            number: files.number,
            id: *id,
        };
        if let Some(record) = read_record(&*fs, &name, files, now, &mut found)? {
            let submission = Submission {
                number: files.number,
                parcel: files.parcel,
                record,
            };
            submissions.insert(*id, submission);
        }
    }
    let highest = submissions.values().map(|it| it.number).max().unwrap_or(0);
    settle_parcels(&*fs, &listed, highest, now, &mut submissions, &mut found)?;
    // The root too: a power cut while the store was made can leave the store file without a sync that holds it.
    for dir in [Dir::Root, Dir::Tmp, Dir::Ready] {
        fs.sync_dir(dir)?;
    }
    found
        .waiting
        .sort_by_key(|waiting| waiting.head.name.number);
    for waiting in &found.waiting {
        if let Some(Record::Journal { synced, .. }) = submissions
            .get_mut(&waiting.head.name.id)
            .map(|submission| &mut submission.record)
            && !*synced
        {
            sync_journal(&*fs, &waiting.head.name)?;
            *synced = true;
        }
    }
    let state = State {
        submissions,
        highest,
        foreign: found.foreign,
        taking: false,
    };
    let store = Store {
        fs,
        name,
        limits,
        stopped: AtomicBool::new(false),
        state: Mutex::new(state),
    };
    Ok((store, found))
}

/// Step 3, the names: what is in `ready`, if every name there is one that the store can have made.
fn list_ready(fs: &dyn Fs, most: u64) -> Result<Listed, Error> {
    let mut entries = 0_u64;
    let mut count = || {
        entries += 1;
        if entries > most {
            return Err(Error::TooManyEntries);
        }
        Ok(())
    };
    for name in fs.list(Dir::Tmp)? {
        name?;
        count()?;
    }
    let mut listed = Listed::new();
    let mut ids = BTreeMap::new();
    for text in fs.list(Dir::Ready)? {
        let text = text?;
        count()?;
        let (name, kind) = FileName::parse(&text).ok_or(Error::BadEntry)?;
        let len = match fs.stat(Dir::Ready, &text) {
            Ok(Some(Entry::File(len))) => len,
            Ok(_) => return Err(Error::BadEntry),
            Err(error) => return Err(unreadable(name, kind, error)),
        };
        let files = listed.entry(name.id).or_insert(Files {
            number: name.number,
            ..Files::default()
        });
        if files.number != name.number || *ids.entry(name.number).or_insert(name.id) != name.id {
            return Err(Error::BadEntry);
        }
        *files.of(kind) = Some(len);
    }
    Ok(listed)
}

/// Step 3, the versions: the first five bytes of each mark, and of each journal that step 5 will read.
fn look_at_versions(fs: &dyn Fs, listed: &Listed) -> Result<(), Error> {
    for (id, files) in listed {
        let name = FileName {
            number: files.number,
            id: *id,
        };
        let (kind, len, magic) = match (files.mark, files.journal) {
            (Some(len), _) => (Kind::Mark, len, MARK_MAGIC),
            // One that is still in `tmp` too was never accepted, and is taken back unread.
            (None, Some(len)) if !is_in_tmp(fs, &name, Kind::Journal)? => {
                (Kind::Journal, len, JOURNAL_MAGIC)
            }
            _ => continue,
        };
        let look = fs
            .open(Dir::Ready, &name.file(kind))
            .map_err(Unread::Io)
            .and_then(|mut file| {
                read_start(&mut file, len, magic, &mut Budget::of_file(len, START))
            });
        match look {
            // Damage is for step 5.
            Ok(_) | Err(Unread::Damaged | Unread::BadLastLine) => {}
            Err(unread) => return Err(closed_by(name, kind, unread)),
        }
    }
    Ok(())
}

fn is_in_tmp(fs: &dyn Fs, name: &FileName, kind: Kind) -> Result<bool, Error> {
    let found = fs.stat(Dir::Tmp, name.file(kind).as_ref())?;
    Ok(matches!(found, Some(Entry::File(_))))
}

/// Step 4. A parcel or journal that is still in `tmp` was never accepted, so it goes from `ready` too, and from there
/// first: where the two names are one file with one link, the other order would leave a damaged one.
fn clean_tmp(fs: &dyn Fs, listed: &mut Listed, found: &mut Found) -> Result<(), Error> {
    loop {
        let mut idle = true;
        found.foreign = 0;
        for text in fs.list(Dir::Tmp)? {
            let text = text?;
            let entry = fs.stat(Dir::Tmp, &text)?;
            let (Some((name, kind)), Some(Entry::File(_))) = (FileName::parse(&text), entry) else {
                // One that is gone since it was listed is nothing.
                found.foreign += u64::from(entry.is_some());
                continue;
            };
            let file = name.file(kind);
            // A mark in `ready` is never taken back: `Lost` may have been said already.
            if kind != Kind::Mark && fs.stat(Dir::Ready, &text)?.is_some() {
                fs.remove(Dir::Ready, &file)?;
                fs.sync_dir(Dir::Ready)?;
                if let Some(files) = listed.get_mut(&name.id) {
                    *files.of(kind) = None;
                }
            }
            fs.remove(Dir::Tmp, &file)?;
            found.removed += 1;
            idle = false;
        }
        // A listing can miss names while its directory changes, so only an idle pass is the last.
        if idle {
            return Ok(());
        }
    }
}

/// Step 5 for one submission: `None` if it has neither a journal nor a mark.
fn read_record(
    fs: &dyn Fs,
    name: &FileName,
    files: &Files,
    now: u64,
    found: &mut Found,
) -> Result<Option<Record>, Error> {
    let marked = |found| Record::Marked {
        journal: files.journal,
        found,
        out_done: false,
    };
    if let Some(len) = files.mark {
        let read = fs
            .open(Dir::Ready, &name.file(Kind::Mark))
            .map_err(Unread::Io)
            .and_then(|file| read_mark(file, len, &mut Budget::of_file(len, MARK)));
        return Ok(Some(marked(match read {
            Ok(time) => time,
            Err(Unread::Damaged | Unread::BadLastLine) => {
                write_mark(fs, name, now)?;
                found.marks_replaced += 1;
                now
            }
            Err(unread) => return Err(closed_by(*name, Kind::Mark, unread)),
        })));
    }
    let Some(len) = files.journal else {
        return Ok(None);
    };
    let stored = match open_journal(fs, name, len) {
        Ok(stored) => stored,
        Err(unread @ (Unread::Damaged | Unread::BadLastLine)) => {
            write_mark(fs, name, now)?;
            found.marked += 1;
            found.bad_last_lines += u64::from(matches!(unread, Unread::BadLastLine));
            return Ok(Some(marked(now)));
        }
        Err(unread) => return Err(closed_by(*name, Kind::Journal, unread)),
    };
    let Stored {
        journal,
        lines,
        torn,
    } = stored;
    if torn > 0 {
        let mut file = fs.append(Dir::Ready, &name.file(Kind::Journal))?;
        file.cut(journal.len())?;
        file.sync()?;
        found.cut += 1;
    }
    if let Progress::Open { before_dot, .. } = &journal.progress {
        let facts = lines.into_iter().filter_map(|line| match line {
            Line::Fact(fact) => Some(fact),
            Line::BeforeDot(_) | Line::OutDone => None,
        });
        found.waiting.push(Waiting {
            head: journal.head.clone(),
            facts: facts.collect(),
            before_dot: before_dot.clone(),
        });
    }
    Ok(Some(Record::Journal {
        journal: Box::new(journal),
        synced: torn > 0,
    }))
}

fn open_journal(fs: &dyn Fs, name: &FileName, len: u64) -> Result<Stored, Unread> {
    // A length that no journal has is refused before the file is opened.
    if !(HEAD as u64..=MAX_JOURNAL as u64).contains(&len) {
        return Err(Unread::Damaged);
    }
    let file = fs
        .open(Dir::Ready, &name.file(Kind::Journal))
        .map_err(Unread::Io)?;
    read_journal(file, len, name, &mut Budget::of_file(len, MAX_JOURNAL))
}

/// Step 6: removes the parcels of what has ended or was never accepted, and marks those whose journal is gone.
fn settle_parcels(
    fs: &dyn Fs,
    listed: &Listed,
    highest: u64,
    now: u64,
    submissions: &mut BTreeMap<Id, Submission>,
    found: &mut Found,
) -> Result<(), Error> {
    for (id, files) in listed {
        if files.parcel.is_none() {
            continue;
        }
        let name = FileName {
            number: files.number,
            id: *id,
        };
        if let Some(submission) = submissions.get_mut(id) {
            if submission.end().is_none() {
                continue;
            }
            if let Record::Journal { synced, .. } = &mut submission.record
                && !*synced
            {
                sync_journal(fs, &name)?;
                *synced = true;
            }
            submission.parcel = None;
        } else {
            // The look, and not the list alone: a list that missed a name would delete an accepted message.
            for kind in [Kind::Journal, Kind::Mark] {
                if fs.stat(Dir::Ready, name.file(kind).as_ref())?.is_some() {
                    return Err(Error::Io(io::Error::other(
                        "a directory was not listed whole",
                    )));
                }
            }
            if name.number <= highest {
                write_mark(fs, &name, now)?;
                found.journals_gone += 1;
                let record = Record::Marked {
                    journal: None,
                    found: now,
                    out_done: false,
                };
                let submission = Submission {
                    number: name.number,
                    parcel: None,
                    record,
                };
                submissions.insert(*id, submission);
            }
        }
        fs.remove(Dir::Ready, &name.file(Kind::Parcel))?;
        found.parcels_removed += 1;
    }
    Ok(())
}

/// Steps 5 to 8 of SCR-097, section 3, for a mark. The only rename that may replace a name in `ready`.
fn write_mark(fs: &dyn Fs, name: &FileName, now: u64) -> Result<(), Error> {
    let file = name.file(Kind::Mark);
    write_new(fs, &file, &encode_mark(now))?;
    fs.rename(&file, Dir::Ready)?;
    fs.sync_dir(Dir::Ready)?;
    Ok(fs.sync_dir(Dir::Tmp)?)
}

fn unreadable(name: FileName, kind: Kind, error: io::Error) -> Error {
    let file = StoredFile { name, kind };
    Error::Unreadable { file, error }
}

/// The error of a store that stays closed because of this file.
fn closed_by(name: FileName, kind: Kind, unread: Unread) -> Error {
    match unread {
        Unread::NewerVersion => Error::NewerFile(StoredFile { name, kind }),
        Unread::OverBudget => Error::OverBudget,
        Unread::Io(error) => unreadable(name, kind, error),
        Unread::Damaged | Unread::BadLastLine => Error::Damaged,
    }
}

/// The operator's way out of [`Error::NewerFile`] and [`Error::Unreadable`]: gives one submission up, with the store
/// closed. Its answer is [`crate::queue::End::Lost`] from then on, whatever its journal says, also if the message was
/// delivered. No other file changes.
///
/// # Errors
///
/// [`Error::NotFound`] if `ready` has no journal and no mark of it. [`Error::NotDamaged`] if its journal or its mark
/// reads well, or its journal is one that the next start takes back. Otherwise the store cannot be used, or the disk
/// failed, also where it cannot say whether the two files are there.
pub fn mark(root: &Path, submission: &FileName, now: u64) -> Result<(), Error> {
    mark_by_hand(&StdFs::lock(root)?, submission, now)
}

pub(super) fn mark_by_hand(fs: &dyn Fs, name: &FileName, now: u64) -> Result<(), Error> {
    check_store(fs)?;
    // A look that fails refuses the mark: the name could be a wrong one.
    let stat = |kind| fs.stat(Dir::Ready, name.file(kind).as_ref());
    let reads_well = match (stat(Kind::Mark)?, stat(Kind::Journal)?) {
        (Some(Entry::File(len)), _) => fs
            .open(Dir::Ready, &name.file(Kind::Mark))
            .is_ok_and(|file| read_mark(file, len, &mut Budget::of_file(len, MARK)).is_ok()),
        (None, Some(Entry::File(len))) => {
            is_in_tmp(fs, name, Kind::Journal)? || open_journal(fs, name, len).is_ok()
        }
        _ => return Err(Error::NotFound),
    };
    if reads_well {
        return Err(Error::NotDamaged);
    }
    if is_in_tmp(fs, name, Kind::Mark)? {
        fs.remove(Dir::Tmp, &name.file(Kind::Mark))?;
    }
    write_mark(fs, name, now)
}
