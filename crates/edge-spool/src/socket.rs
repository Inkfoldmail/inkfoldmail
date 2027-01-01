//! The socket on which `edge-smtpd` hands over mail (SCR-059, S2 to S4). Its directory is the wall: whoever may pass
//! through it may connect. The deployment makes the directory; nobody here makes or repairs it.

use std::fs::{self, File, Permissions, TryLockError};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::{Path, PathBuf};

use inkfold_obs::error;

/// The name of the socket in its directory.
const NAME: &str = "socket";
/// Constants of the edge image (SCR-059, S5). The group of each process has the number of its UID.
pub const EDGE_SMTPD: u32 = 47_101;
pub const EDGE_OUT: u32 = 47_102;
pub const EDGE_KEYD: u32 = 47_104;
pub const EDGE_SPOOL: u32 = 47_105;
/// All twelve bits: the owner makes and removes files, the group passes through, nobody else gets in.
const DIRECTORY_MODE: u32 = 0o710;
/// `connect` needs the right to write, and the `umask` could take it away.
const SOCKET_MODE: u32 = 0o666;

/// Binds the socket in `directory`, which has to belong to `owner`, this daemon, and to `group`, that of the caller.
/// The lock on the directory is held until the process ends. For `run`, which holds the lock of the spool by then.
/// `run` logs the number of the system's error. A failure without one has a line here.
pub fn bind(directory: &Path, owner: u32, group: u32) -> io::Result<UnixListener> {
    let (socket, lock) = open(directory, owner, group, File::try_lock).map_err(Refused::log)?;
    // Only the end of the process closes it. A daemon calls this once for each directory.
    std::mem::forget(lock);
    Ok(socket)
}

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

impl Refused {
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

/// [`bind`] without the log. The lock is given back with the file. `lock` is a value, because no test can make a file
/// system refuse one.
fn open(
    directory: &Path,
    owner: u32,
    group: u32,
    lock: impl FnOnce(&File) -> Result<(), TryLockError>,
) -> Result<(UnixListener, File), Refused> {
    // Without a slash at the end, because `lstat` follows a link that has one.
    let directory: PathBuf = directory.components().collect();
    check(&directory, owner, group)?;
    let held = File::open(&directory)?;
    lock(&held).map_err(|error| match error {
        TryLockError::WouldBlock => Refused::Held,
        TryLockError::Error(error) => Refused::Io(error),
    })?;
    // The lock has to be on the directory that lies there now, not on one that was there a moment ago.
    let locked = held.metadata()?;
    if check(&directory, owner, group)? != (locked.dev(), locked.ino()) {
        return Err(Refused::BadDirectory);
    }

    let path = directory.join(NAME);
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
    Ok((socket, held))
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
