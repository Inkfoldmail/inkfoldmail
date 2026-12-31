//! The one way to the file system, so that a test can stop after any step.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::time::SystemTime;

pub(crate) type Names = Box<dyn Iterator<Item = io::Result<OsString>>>;

pub(crate) trait Disk: Send + Sync {
    /// Makes one directory. Its parent must exist.
    fn make_dir(&self, dir: &Path) -> io::Result<()>;
    /// Makes the names in `dir` durable.
    fn sync_dir(&self, dir: &Path) -> io::Result<()>;
    /// Fails if the name is taken.
    fn create(&self, file: &Path) -> io::Result<Box<dyn NewFile>>;
    /// The length and the bytes of one open file.
    fn open(&self, file: &Path) -> io::Result<(u64, Box<dyn Read + Send>)>;
    /// Replaces a file named `to`.
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
    fn remove(&self, file: &Path) -> io::Result<()>;
    /// Does not follow a symbolic link.
    fn stat(&self, path: &Path) -> io::Result<Stat>;
    fn list(&self, dir: &Path) -> io::Result<Names>;
}

pub(crate) trait NewFile {
    fn write(&mut self, piece: &[u8]) -> io::Result<()>;
    /// Makes the contents durable, not the name.
    fn sync(&self) -> io::Result<()>;
}

#[derive(Clone, Copy)]
pub(crate) struct Stat {
    pub is_dir: bool,
    pub is_file: bool,
    pub modified: SystemTime,
}

pub(crate) struct OsDisk;

impl Disk for OsDisk {
    fn make_dir(&self, dir: &Path) -> io::Result<()> {
        DirBuilder::new().mode(0o700).create(dir)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        File::open(dir)?.sync_all()
    }

    fn create(&self, file: &Path) -> io::Result<Box<dyn NewFile>> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(file)?;
        Ok(Box::new(file))
    }

    fn open(&self, file: &Path) -> io::Result<(u64, Box<dyn Read + Send>)> {
        let file = File::open(file)?;
        // From the open file and not from its name, so length and bytes are of one file.
        Ok((file.metadata()?.len(), Box::new(file)))
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }

    fn remove(&self, file: &Path) -> io::Result<()> {
        fs::remove_file(file)
    }

    fn stat(&self, path: &Path) -> io::Result<Stat> {
        let found = fs::symlink_metadata(path)?;
        Ok(Stat {
            is_dir: found.is_dir(),
            is_file: found.is_file(),
            modified: found.modified()?,
        })
    }

    fn list(&self, dir: &Path) -> io::Result<Names> {
        Ok(Box::new(
            fs::read_dir(dir)?.map(|entry| Ok(entry?.file_name())),
        ))
    }
}

impl NewFile for File {
    fn write(&mut self, piece: &[u8]) -> io::Result<()> {
        self.write_all(piece)
    }

    fn sync(&self) -> io::Result<()> {
        self.sync_all()
    }
}
