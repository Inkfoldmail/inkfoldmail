//! The file operations the store needs, and nothing more. The tests put a fake behind this seam. A copy of that of
//! `inkfold-spool` (SCR-097, O7), with the directory above the two, an append and a cut.

use std::ffi::{OsStr, OsString};
use std::fs::{DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use super::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Dir {
    /// The directory above the other two.
    Root,
    Tmp,
    Ready,
}

impl Dir {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Root => "",
            Self::Tmp => "tmp",
            Self::Ready => "ready",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Entry {
    /// A regular file and its length.
    File(u64),
    /// A directory, a link or anything else. Never followed.
    Other,
}

pub(super) type Names = Box<dyn Iterator<Item = io::Result<OsString>>>;

pub(super) trait Fs: Send + Sync {
    /// The file system a directory is on, or `None` if it is missing or not a directory.
    fn device(&self, dir: Dir) -> io::Result<Option<u64>>;
    fn make_dir(&self, dir: Dir) -> io::Result<()>;
    fn list(&self, dir: Dir) -> io::Result<Names>;
    fn stat(&self, dir: Dir, name: &OsStr) -> io::Result<Option<Entry>>;
    /// Fails if the name exists.
    fn create(&self, dir: Dir, name: &str) -> io::Result<Box<dyn Writable>>;
    /// A file that exists, to be written behind its end.
    fn append(&self, dir: Dir, name: &str) -> io::Result<Box<dyn Writable>>;
    fn open(&self, dir: Dir, name: &str) -> io::Result<Box<dyn Read + Send>>;
    /// Renames from `tmp` to the same name in `to`. Replaces a file there: the caller checks first.
    fn rename(&self, name: &str, to: Dir) -> io::Result<()>;
    fn remove(&self, dir: Dir, name: &str) -> io::Result<()>;
    fn sync_dir(&self, dir: Dir) -> io::Result<()>;
}

pub(super) trait Writable: Send {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()>;
    /// Cuts the file off at this length.
    fn cut(&mut self, len: u64) -> io::Result<()>;
    fn sync(&mut self) -> io::Result<()>;
}

/// The real file system. The lock lasts as long as this value.
pub(super) struct StdFs {
    root: PathBuf,
    _lock: File,
}

impl StdFs {
    pub(super) fn lock(root: &Path) -> Result<Self, Error> {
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

    fn dir(&self, dir: Dir) -> PathBuf {
        self.root.join(dir.name())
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
        let found = unless_missing(self.dir(dir).symlink_metadata())?;
        Ok(found.filter(std::fs::Metadata::is_dir).map(|dir| dir.dev()))
    }

    fn make_dir(&self, dir: Dir) -> io::Result<()> {
        DirBuilder::new().mode(0o700).create(self.dir(dir))
    }

    fn list(&self, dir: Dir) -> io::Result<Names> {
        let entries = self.dir(dir).read_dir()?;
        Ok(Box::new(entries.map(|entry| Ok(entry?.file_name()))))
    }

    fn stat(&self, dir: Dir, name: &OsStr) -> io::Result<Option<Entry>> {
        let found = unless_missing(self.dir(dir).join(name).symlink_metadata())?;
        Ok(found.map(|found| {
            if found.is_file() {
                Entry::File(found.len())
            } else {
                Entry::Other
            }
        }))
    }

    fn create(&self, dir: Dir, name: &str) -> io::Result<Box<dyn Writable>> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        Ok(Box::new(options.open(self.dir(dir).join(name))?))
    }

    fn append(&self, dir: Dir, name: &str) -> io::Result<Box<dyn Writable>> {
        let file = OpenOptions::new()
            .append(true)
            .open(self.dir(dir).join(name))?;
        Ok(Box::new(file))
    }

    fn open(&self, dir: Dir, name: &str) -> io::Result<Box<dyn Read + Send>> {
        Ok(Box::new(File::open(self.dir(dir).join(name))?))
    }

    fn rename(&self, name: &str, to: Dir) -> io::Result<()> {
        std::fs::rename(self.dir(Dir::Tmp).join(name), self.dir(to).join(name))
    }

    fn remove(&self, dir: Dir, name: &str) -> io::Result<()> {
        std::fs::remove_file(self.dir(dir).join(name))
    }

    fn sync_dir(&self, dir: Dir) -> io::Result<()> {
        File::open(self.dir(dir))?.sync_all()
    }
}

impl Writable for File {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.write_all(bytes)
    }

    fn cut(&mut self, len: u64) -> io::Result<()> {
        self.set_len(len)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.sync_all()
    }
}
