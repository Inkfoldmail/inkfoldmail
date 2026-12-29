//! The socket on which `vault-core` asks (SCR-059, S2 to S4, for the pair of SCR-064, decision 2). Its directory is the
//! wall: whoever may pass through it may connect. The deployment makes the directory; nobody here makes or repairs it.
//!
//! As in `edge-spool`, but in two steps, because the database is opened between them.

use std::fs::{self, File, Permissions, TryLockError};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::{Path, PathBuf};

use inkfold_obs::error;

/// The name of the socket in its directory.
const NAME: &str = "socket";
/// All twelve bits: the owner makes and removes files, the group passes through, nobody else gets in.
const DIRECTORY_MODE: u32 = 0o710;
/// `connect` needs the right to write, and the `umask` could take it away.
const SOCKET_MODE: u32 = 0o666;

/// Why there is no socket.
#[derive(Debug)]
enum Refused {
    /// No directory, or its owner, group or mode is wrong.
    BadDirectory,
    /// Another process has the lock.
    Held,
    /// Something else lies at the path of the socket. It is kept.
    NoSocket,
    PathTooLong,
    Io(io::Error),
}

impl From<io::Error> for Refused {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<TryLockError> for Refused {
    fn from(error: TryLockError) -> Self {
        match error {
            TryLockError::WouldBlock => Self::Held,
            TryLockError::Error(error) => Self::Io(error),
        }
    }
}

impl Refused {
    /// The caller logs the number of the system's error. A failure without one has a line here.
    fn log(self) -> io::Error {
        match self {
            Self::Io(error) => return error,
            Self::BadDirectory => error!("the directory of the socket is not as it must be"),
            Self::Held => error!("the directory of the socket is held by another process"),
            Self::NoSocket => error!("something that is no socket lies in the place of the socket"),
            Self::PathTooLong => error!("the path of the socket is too long"),
        }
        ErrorKind::Other.into()
    }
}

/// The directory, checked and locked. Nothing in it was touched.
#[derive(Debug)]
pub struct Held {
    directory: PathBuf,
    owner: u32,
    group: u32,
    lock: File,
}

/// `directory` has to belong to `owner`, this daemon, and to `group`, that of the caller.
pub fn lock(directory: &Path, owner: u32, group: u32) -> io::Result<Held> {
    try_lock(directory, owner, group).map_err(Refused::log)
}

fn try_lock(directory: &Path, owner: u32, group: u32) -> Result<Held, Refused> {
    // Without a slash at the end, because `lstat` follows a link that has one.
    let directory: PathBuf = directory.components().collect();
    check(&directory, owner, group)?;
    let lock = File::open(&directory)?;
    lock.try_lock()?;
    let held = Held {
        directory,
        owner,
        group,
        lock,
    };
    held.in_its_place()?;
    Ok(held)
}

impl Held {
    /// Binds the socket. The lock is then held until the process ends.
    pub fn bind(self) -> io::Result<UnixListener> {
        let (socket, lock) = self.try_bind().map_err(Refused::log)?;
        // Only the end of the process closes it. A daemon calls this once.
        std::mem::forget(lock);
        Ok(socket)
    }

    /// The lock has to be on the directory that lies there now, not on one that was there before.
    fn in_its_place(&self) -> Result<(), Refused> {
        let locked = self.lock.metadata()?;
        if check(&self.directory, self.owner, self.group)? == (locked.dev(), locked.ino()) {
            Ok(())
        } else {
            Err(Refused::BadDirectory)
        }
    }

    fn try_bind(self) -> Result<(UnixListener, File), Refused> {
        // Again, because the database was opened since.
        self.in_its_place()?;
        let path = self.directory.join(NAME);
        let address = SocketAddr::from_pathname(&path).map_err(|_| Refused::PathTooLong)?;
        match fs::symlink_metadata(&path) {
            // Nobody else serves this directory while the lock is held, so a crash left it.
            Ok(left) if left.file_type().is_socket() => fs::remove_file(&path)?,
            Ok(_) => return Err(Refused::NoSocket),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        // Until the next line the `umask` decides. A caller can be shut out for that moment; nobody else gets in.
        let socket = UnixListener::bind_addr(&address)?;
        fs::set_permissions(&path, Permissions::from_mode(SOCKET_MODE))?;
        Ok((socket, self.lock))
    }
}

/// Says which directory it is, if it is as it must be. Follows no link.
fn check(directory: &Path, owner: u32, group: u32) -> Result<(u64, u64), Refused> {
    let found = fs::symlink_metadata(directory)?;
    if found.is_dir()
        && found.uid() == owner
        && found.gid() == group
        && found.mode() & 0o7777 == DIRECTORY_MODE
    {
        Ok((found.dev(), found.ino()))
    } else {
        Err(Refused::BadDirectory)
    }
}

#[cfg(test)]
mod tests;
