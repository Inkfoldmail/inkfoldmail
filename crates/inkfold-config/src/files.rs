//! The files of a host, and the mark of a program (SCR-033, decisions 5 and 6).
//!
//! `std` cannot open a file with "follow no link". So the path is looked at once, before the file is opened, and
//! everything that counts is asked of the open file, that it is the one that was looked at too.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown};
use std::path::{Path, PathBuf};

use crate::load::{MARK_LEN, MAX_LEN};
use crate::{Error, TEST_MARKER, Verified, load};

#[cfg(test)]
mod tests;

const MARK: &str = "config-mark";
const NEW_MARK: &str = "config-mark.new";

/// Who asks: the eight daemons of B3.1 and the admin program. Each has a mark of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    EdgeSmtpd,
    EdgeOut,
    EdgeKeyd,
    EdgeSpool,
    EdgePublic,
    EdgeGate,
    VaultCore,
    VaultAuth,
    InkfoldmailAdmin,
}

impl Program {
    /// The name of the binary, and the user that it runs as: constants of the images (`plan/status/T15g2.md`; SCR-074,
    /// part 3).
    fn identity(self) -> (&'static str, u32) {
        match self {
            Self::EdgeSmtpd => ("edge-smtpd", 47_101),
            Self::EdgeOut => ("edge-out", 47_102),
            Self::EdgeKeyd => ("edge-keyd", 47_104),
            Self::EdgeSpool => ("edge-spool", 47_105),
            Self::EdgePublic => ("edge-public", 47_106),
            Self::EdgeGate => ("edge-gate", 47_107),
            Self::VaultCore => ("vault-core", 47_201),
            Self::VaultAuth => ("vault-auth", 47_202),
            Self::InkfoldmailAdmin => ("inkfoldmail-admin", 47_203),
        }
    }
}

/// The settings of `program` from the signed configuration of this host, or the reason why it must not start.
///
/// `take` picks what the program needs. What it gives comes out only after the program's mark is on the disk, and an
/// error of `take` leaves the mark as it was.
///
/// Call it on the main thread, before there is another one (SCR-074, part 1). On an error write [`Error::line`] with
/// `inkfold_obs::refuse`, and end.
///
/// # Errors
///
/// The first [`Error`] that applies, in the order of SCR-033.
pub fn installed<T>(
    program: Program,
    take: impl FnOnce(&Verified) -> Result<T, Error>,
) -> Result<T, Error> {
    let (name, user) = program.identity();
    let host = Host {
        shared: "/etc/inkfoldmail".into(),
        root: 0,
        own: Path::new("/var/lib/inkfoldmail").join(name),
        user,
    };
    host.installed(take, File::sync_all)
}

/// What is done to the mark's file and directory: a value, because no test can make a real disk fail at each of them.
trait Disk {
    fn give(&mut self, file: &File, user: u32) -> io::Result<()> {
        fchown(file, Some(user), None)
    }

    fn write(&mut self, mut file: &File, bytes: &[u8]) -> io::Result<()> {
        file.write_all(bytes)
    }

    fn sync(&mut self, file: &File) -> io::Result<()>;
}

/// `File::sync_all` is the real disk.
impl<F: FnMut(&File) -> io::Result<()>> Disk for F {
    fn sync(&mut self, file: &File) -> io::Result<()> {
        self(file)
    }
}

/// Where the files lie, and whose they are.
struct Host {
    /// The directory of the three files.
    shared: PathBuf,
    root: u32,
    /// The directory of the program's mark.
    own: PathBuf,
    user: u32,
}

impl Host {
    fn installed<T>(
        &self,
        take: impl FnOnce(&Verified) -> Result<T, Error>,
        mut disk: impl Disk,
    ) -> Result<T, Error> {
        // In what is no directory no file is found.
        open(&self.shared, self.root, |path| File::open(path)).ok_or(Error::Files)?;
        let own = self.open_own().ok_or(Error::Files)?;
        let shared =
            |name, most| read(&self.shared.join(name), self.root, most).ok_or(Error::Files);
        let file = shared("config", MAX_LEN)?;
        let key = shared("owner-key", 32)?;
        let install_id = shared("install-id", 16)?;
        let mark = self.mark().ok_or(Error::Files)?;
        let install_id = install_id.try_into().map_err(|_| Error::Files)?;
        is_of_this_build(&install_id)?;

        let verified = load(&file, &key, &install_id, &mark)?;
        // Before `take`, which need not ask for a field: no program goes on with a file that another one refuses.
        verified.fields()?;
        let taken = take(&verified)?;
        if verified.mark()[..] == mark {
            // The start that raised it may have ended before this, and then a power cut could bring the older one back.
            disk.sync(&own).map_err(|_| Error::MarkWrite)?;
        } else {
            self.raise(&own, &mark, verified.mark(), disk)
                .ok_or(Error::MarkWrite)?;
        }
        Ok(taken)
    }

    fn open_own(&self) -> Option<File> {
        let (own, found) = open(&self.own, self.user, |path| File::open(path))?;
        (found.mode() & 0o7777 == 0o700).then_some(own)
    }

    fn mark(&self) -> Option<Vec<u8>> {
        read(&self.own.join(MARK), self.user, MARK_LEN)
    }

    /// Writes `new` over `old`, which has to be there still. `own` is the open directory; its lock ends with it.
    fn raise(
        &self,
        own: &File,
        old: &[u8],
        new: &[u8; MARK_LEN],
        mut disk: impl Disk,
    ) -> Option<()> {
        own.try_lock().ok()?;
        // The lock has to be on the directory that lies there now, not on one that was there a moment ago.
        let now = self.open_own()?.metadata().ok()?;
        if !is_same(&now, &own.metadata().ok()?) || self.mark()? != old {
            return None;
        }

        let path = self.own.join(NEW_MARK);
        let mut options = OpenOptions::new();
        options.write(true);
        let file = match fs::symlink_metadata(&path) {
            // Fails if something is there by now, a link too.
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let made = options.create_new(true).mode(0o600).open(&path).ok()?;
                // Root may start a program too, and a mark of root's would be refused from then on.
                if disk.give(&made, self.user).is_err() {
                    fs::remove_file(&path).ok();
                    return None;
                }
                made
            }
            // A crash left it. It is emptied only when it is known to be that file and no other name of the mark.
            _ => {
                let (left, found) = open(&path, self.user, |path| options.open(path))?;
                if !found.is_file() || found.nlink() != 1 {
                    return None;
                }
                left.set_len(0).ok()?;
                left
            }
        };
        disk.write(&file, new).ok()?;
        disk.sync(&file).ok()?;
        fs::rename(&path, self.own.join(MARK)).ok()?;
        disk.sync(own).ok()
    }
}

/// Row 4: an id whose first 12 bytes are zero is a test install's. A test build takes no other, and no other build it.
fn is_of_this_build(install_id: &[u8; 16]) -> Result<(), Error> {
    match (TEST_MARKER, install_id.starts_with(&[0; 12])) {
        (Some(marker), true) => {
            // So that no program of a test build is without it (SCR-074, rule 4).
            std::hint::black_box(marker);
            Ok(())
        }
        (None, false) => Ok(()),
        _ => Err(Error::Install),
    }
}

/// Opens a file or a directory that belongs to `owner` and that nobody else may write. Follows no link at the end of
/// `path`. `how` opens it, and is a value so that a test can come between the look and the open.
fn open(
    path: &Path,
    owner: u32,
    how: impl FnOnce(&Path) -> io::Result<File>,
) -> Option<(File, Metadata)> {
    let seen = fs::symlink_metadata(path).ok()?;
    // Before it is opened, because that waits if it is a pipe.
    if !seen.is_file() && !seen.is_dir() {
        return None;
    }
    let file = how(path).ok()?;
    let found = file.metadata().ok()?;
    let good = is_same(&seen, &found) && found.uid() == owner && found.mode() & 0o022 == 0;
    good.then_some((file, found))
}

fn is_same(a: &Metadata, b: &Metadata) -> bool {
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

/// A whole regular file, or `most` bytes and one of a longer one.
fn read(path: &Path, owner: u32, most: usize) -> Option<Vec<u8>> {
    let (file, found) = open(path, owner, |path| File::open(path))?;
    let mut bytes = Vec::new();
    let limit = u64::try_from(most).ok()? + 1;
    file.take(limit).read_to_end(&mut bytes).ok()?;
    found.is_file().then_some(bytes)
}
