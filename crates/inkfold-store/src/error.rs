use std::{fmt, io};

/// Why the store refused or failed. It carries no path, no id and no text from the input (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The blob is larger than the caller's [`Budget`](crate::Budget).
    OverBudget,
    /// The disk is full, or the disk quota of the process is.
    NoSpace,
    /// The account has no directory.
    NoSuchAccount,
    NoSuchBlob,
    /// A blob, or a temporary file, of this id is there already. It was not touched.
    BlobExists,
    /// The caller's reader failed, not the disk.
    Reader(io::ErrorKind),
    /// Any other failure of the disk.
    Disk(io::ErrorKind),
}

/// For errors of the disk only: one of the caller's reader is a [`StoreError::Reader`].
impl From<io::Error> for StoreError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Self::NoSpace,
            kind => Self::Disk(kind),
        }
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OverBudget => f.write_str("blob over the budget"),
            Self::NoSpace => f.write_str("no space left"),
            Self::NoSuchAccount => f.write_str("no such account"),
            Self::NoSuchBlob => f.write_str("no such blob"),
            Self::BlobExists => f.write_str("blob exists already"),
            Self::Reader(kind) => write!(f, "reading the input failed: {kind}"),
            Self::Disk(kind) => write!(f, "disk failure: {kind}"),
        }
    }
}

impl std::error::Error for StoreError {}
