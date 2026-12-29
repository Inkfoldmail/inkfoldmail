use std::fmt;
use std::io::{self, ErrorKind};

/// What went wrong. It never names a file.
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
    /// Input or output failed.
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
            Self::NoRoom => "no room in the spool",
            Self::BadName => "not a record name",
            Self::NameTaken => "the name is in use",
            Self::NotFound => "no such record",
            Self::Stopped => "the spool has stopped",
            Self::Locked => "the spool is open already",
            Self::BadDirectory => "a spool directory is missing or misplaced",
            Self::Io(error) => return write!(f, "input or output failed: {error}"),
        })
    }
}

impl std::error::Error for Error {}
