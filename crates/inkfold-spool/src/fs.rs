//! The file operations the store needs, and nothing more. The tests put a fake behind this seam.

use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Dir {
    Tmp,
    Ready,
    Inflight,
}

impl Dir {
    pub(crate) const ALL: [Self; 3] = [Self::Tmp, Self::Ready, Self::Inflight];

    fn name(self) -> &'static str {
        match self {
            Self::Tmp => "tmp",
            Self::Ready => "ready",
            Self::Inflight => "inflight",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Entry {
    /// A regular file and its length.
    File(u64),
    /// A directory, a link or anything else. Never followed.
    Other,
}

pub(crate) type Names = Box<dyn Iterator<Item = io::Result<OsString>>>;

pub(crate) trait Fs: Send + Sync {
    /// The file system a directory is on, or `None` if it is missing or not a directory.
    fn device(&self, dir: Dir) -> io::Result<Option<u64>>;
    fn list(&self, dir: Dir) -> io::Result<Names>;
    fn stat(&self, dir: Dir, name: &OsStr) -> io::Result<Option<Entry>>;
    /// Fails if the name exists.
    fn create(&self, dir: Dir, name: &str) -> io::Result<Box<dyn NewFile>>;
    fn open(&self, dir: Dir, name: &str) -> io::Result<Box<dyn Read + Send>>;
    /// Replaces a file at the target: the caller checks first.
    fn rename(&self, from: Dir, to: Dir, name: &str) -> io::Result<()>;
    fn remove(&self, dir: Dir, name: &str) -> io::Result<()>;
    fn sync_dir(&self, dir: Dir) -> io::Result<()>;
}

pub(crate) trait NewFile: Send {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()>;
    fn sync(&mut self) -> io::Result<()>;
}

/// The real file system. The lock lasts as long as this value.
pub(crate) struct StdFs {
    root: PathBuf,
    _lock: File,
}

impl StdFs {
    pub(crate) fn lock(root: &Path) -> Result<Self, Error> {
        let lock = File::open(root)?;
        match lock.try_lock() {
            Ok(()) => Ok(Self {
                root: root.to_owned(),
                _lock: lock,
            }),
            Err(TryLockError::WouldBlock) => Err(Error::Locked),
            Err(TryLockError::Error(error)) => Err(error.into()),
        }
    }

    fn path(&self, dir: Dir, name: impl AsRef<Path>) -> PathBuf {
        self.root.join(dir.name()).join(name)
    }
}

fn unless_missing<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

impl Fs for StdFs {
    fn device(&self, dir: Dir) -> io::Result<Option<u64>> {
        let found = unless_missing(self.root.join(dir.name()).symlink_metadata())?;
        Ok(found.filter(std::fs::Metadata::is_dir).map(|dir| dir.dev()))
    }

    fn list(&self, dir: Dir) -> io::Result<Names> {
        let entries = self.root.join(dir.name()).read_dir()?;
        Ok(Box::new(entries.map(|entry| Ok(entry?.file_name()))))
    }

    fn stat(&self, dir: Dir, name: &OsStr) -> io::Result<Option<Entry>> {
        let found = unless_missing(self.path(dir, name).symlink_metadata())?;
        Ok(found.map(|found| {
            if found.is_file() {
                Entry::File(found.len())
            } else {
                Entry::Other
            }
        }))
    }

    fn create(&self, dir: Dir, name: &str) -> io::Result<Box<dyn NewFile>> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        Ok(Box::new(options.open(self.path(dir, name))?))
    }

    fn open(&self, dir: Dir, name: &str) -> io::Result<Box<dyn Read + Send>> {
        Ok(Box::new(File::open(self.path(dir, name))?))
    }

    fn rename(&self, from: Dir, to: Dir, name: &str) -> io::Result<()> {
        std::fs::rename(self.path(from, name), self.path(to, name))
    }

    fn remove(&self, dir: Dir, name: &str) -> io::Result<()> {
        std::fs::remove_file(self.path(dir, name))
    }

    fn sync_dir(&self, dir: Dir) -> io::Result<()> {
        File::open(self.root.join(dir.name()))?.sync_all()
    }
}

impl NewFile for File {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.write_all(bytes)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.sync_all()
    }
}
