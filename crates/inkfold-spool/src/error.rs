use std::fmt;
use std::io::{self, ErrorKind};

use crate::ListName;

/// What went wrong. No text of it names a file.
#[derive(Debug)]
pub enum Error {
    /// The byte limit is reached or the disk is full.
    NoRoom,
    /// The name is not one a record can have.
    BadName,
    /// The spool has a file of this name.
    NameTaken,
    /// No record of this name is stored, or it is taken.
    NotFound,
    /// An earlier failure left the state of the disk unknown. Open the spool again.
    Stopped,
    /// The spool is open already, here or in another process.
    Locked,
    /// `tmp` or `ready` is missing, is no directory or is on another file system than the other.
    BadDirectory,
    /// The caller's record is at fault: a header too long, parts too large for a frame, or parts that do not
    /// match `lens`. Or its message is: it has no record, or more than 100.
    BadRecord,
    /// The stored file is not whole, or not the record of its name. It is kept.
    Damaged,
    /// The stored file has a version that this program does not know. It is kept.
    UnknownVersion,
    /// The budget of the check is used up. This says nothing about the file.
    OverBudget,
    /// The disk failed at the read of the list of a message, a file in `tmp`. The spool does not open until an
    /// operator removes that file. Its name comes from
    /// [`ListName::for_operator_alert`] only.
    UnreadableList { list: ListName, error: io::Error },
    /// Input or output failed. This says nothing about the file.
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        // A read of a taken file carries the spool's own error through `io::Read`.
        error.downcast().unwrap_or_else(|error| match error.kind() {
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded => Self::NoRoom,
            _ => Self::Io(error),
        })
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoRoom => "no room in the spool",
            Self::BadName => "not a record name",
            Self::NameTaken => "the name is in use",
            Self::NotFound => "no such record",
            Self::Stopped => "the spool has stopped",
            Self::Locked => "the spool is open already",
            Self::BadDirectory => "a spool directory is missing or misplaced",
            Self::BadRecord => "the parts or the header do not fit a record",
            Self::Damaged => "the record is damaged",
            Self::UnknownVersion => "the record has an unknown version",
            Self::OverBudget => "the budget is used up",
            Self::UnreadableList { error, .. } => {
                return write!(f, "the list of a message cannot be read: {error}");
            }
            Self::Io(error) => return write!(f, "input or output failed: {error}"),
        })
    }
}

impl std::error::Error for Error {}
