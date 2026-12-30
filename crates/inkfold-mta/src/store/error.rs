use std::fmt;
use std::io::{self, ErrorKind};

use super::StoredFile;

/// What went wrong. No text of it names a file or an id.
#[derive(Debug)]
pub enum Error {
    /// A limit is reached or the disk is full.
    NoRoom,
    /// An earlier failure left the state of the disk unknown. Open the store again.
    Stopped,
    /// The store is open already, here or in another process.
    Locked,
    /// There is no store. Only [`super::create`] makes one.
    NoStore,
    /// The making of the store was not finished. [`super::create`] takes it back.
    Unfinished,
    /// The store file is damaged.
    DamagedStore,
    /// The store file has a version that this program does not know.
    NewerStore,
    /// [`super::create`] found a store, or files that belong to one.
    NotEmpty,
    /// `tmp` or `ready` is missing, is no directory or is on another file system than the other.
    BadDirectory,
    /// `ready` has an entry that is no file of the store, or two names there contradict each other.
    BadEntry,
    /// The two directories have more entries than the caller's limit.
    TooManyEntries,
    /// This journal or mark has a version that this program does not know. [`super::mark`] is the way out.
    NewerFile(StoredFile),
    /// The disk failed at this file. [`super::mark`] is the way out if that stays, but only for a journal or a mark that
    /// cannot be read: not for a parcel, and not where the disk cannot say whether the file is there.
    Unreadable { file: StoredFile, error: io::Error },
    /// The budget of a reader is used up. This says nothing about the file.
    OverBudget,
    /// The submission is stored already.
    Known,
    /// Another body is being taken.
    Busy,
    /// The submission is at fault: its size, its number of recipients, or the end of its key.
    BadSubmission,
    /// The line does not fit the journal. Nothing was written.
    BadLine,
    /// Only a result, the end and `OutDone` still fit the journal. Nothing was written.
    JournalFull,
    /// There is no such submission, or it has ended.
    NotFound,
    /// The submission needs no mark of the operator.
    NotDamaged,
    /// The parcel is missing, or it is not the one that was accepted. The file stays.
    Damaged,
    /// Input or output failed. This says nothing about a file.
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded => Self::NoRoom,
            _ => Self::Io(error),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoRoom => "no room in the store",
            Self::Stopped => "the store has stopped",
            Self::Locked => "the store is open already",
            Self::NoStore => "there is no store",
            Self::Unfinished => "the store was not finished",
            Self::DamagedStore => "the store file is damaged",
            Self::NewerStore => "the store file has an unknown version",
            Self::NotEmpty => "there is a store or a part of one already",
            Self::BadDirectory => "a directory of the store is missing or misplaced",
            Self::BadEntry => "a name in the store is not one it can have",
            Self::TooManyEntries => "the store has more entries than the limit",
            Self::NewerFile(_) => "a file of a submission has an unknown version",
            Self::Unreadable { error, .. } => {
                return write!(f, "a file of a submission cannot be read: {error}");
            }
            Self::OverBudget => "the budget is used up",
            Self::Known => "the submission is stored already",
            Self::Busy => "another body is being taken",
            Self::BadSubmission => "the submission is out of range",
            Self::BadLine => "the line does not fit the journal",
            Self::JournalFull => "the journal is full",
            Self::NotFound => "no such submission",
            Self::NotDamaged => "the submission needs no mark",
            Self::Damaged => "the parcel is damaged",
            Self::Io(error) => return write!(f, "input or output failed: {error}"),
        })
    }
}

impl std::error::Error for Error {}

/// Why a store file, a journal or a mark was not read.
#[doc(hidden)]
#[derive(Debug)]
pub enum Unread {
    Damaged,
    /// Damaged too: the last whole line has a wrong hash (SCR-097, O3). The operator is told of these.
    BadLastLine,
    NewerVersion,
    OverBudget,
    Io(io::Error),
}
