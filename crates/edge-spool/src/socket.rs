//! The spool sockets for `edge-smtpd` and `edge-out` (SCR-059, S2 to S4). The deployment makes their directories.
//! Each directory limits who can connect. The spool never makes or repairs it.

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

/// The directory and the IDs that the deployment must give it.
#[derive(Clone, Copy)]
pub struct Directory<'a> {
    pub path: &'a Path,
    pub owner: u32,
    pub group: u32,
}

/// Locks both directories before either socket is touched. The spool lock is already held.
pub fn bind_pair(
    first: Directory<'_>,
    second: Directory<'_>,
) -> io::Result<(UnixListener, UnixListener)> {
    bind_pair_with(first, second, File::try_lock).map_err(Refused::log)
}

fn bind_pair_with(
    first: Directory<'_>,
    second: Directory<'_>,
    mut take: impl FnMut(&File) -> Result<(), TryLockError>,
) -> Result<(UnixListener, UnixListener), Refused> {
    let first = lock(first, &mut take)?;
    let second = lock(second, &mut take)?;
    first.recheck()?;
    second.recheck()?;
    let inbound = first.bind()?;
    let outbound = second.bind()?;
    // Only the end of the process releases either directory.
    std::mem::forget((first.held, second.held));
    Ok((inbound, outbound))
}

/// The single-directory binder used by tests that only start one listener.
#[cfg(test)]
pub fn bind(directory: &Path, owner: u32, group: u32) -> io::Result<UnixListener> {
    let (socket, lock) = open(directory, owner, group, File::try_lock).map_err(Refused::log)?;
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

/// A lock and the path and IDs to which it must still belong at bind time.
struct Locked {
    directory: PathBuf,
    owner: u32,
    group: u32,
    held: File,
}

fn lock(
    directory: Directory<'_>,
    take: impl FnOnce(&File) -> Result<(), TryLockError>,
) -> Result<Locked, Refused> {
    let Directory { path, owner, group } = directory;
    // Without a slash at the end, because `lstat` follows a link that has one.
    let directory: PathBuf = path.components().collect();
    check(&directory, owner, group)?;
    let held = File::open(&directory)?;
    take(&held).map_err(|error| match error {
        TryLockError::WouldBlock => Refused::Held,
        TryLockError::Error(error) => Refused::Io(error),
    })?;
    Ok(Locked {
        directory,
        owner,
        group,
        held,
    })
}

impl Locked {
    fn recheck(&self) -> Result<(), Refused> {
        let locked = self.held.metadata()?;
        if check(&self.directory, self.owner, self.group)? != (locked.dev(), locked.ino()) {
            return Err(Refused::BadDirectory);
        }
        Ok(())
    }

    fn bind(&self) -> Result<UnixListener, Refused> {
        let path = self.directory.join(NAME);
        let address = SocketAddr::from_pathname(&path).map_err(|_| Refused::PathTooLong)?;
        match fs::symlink_metadata(&path) {
            // Nobody else serves this directory while the lock is held, so a crash left it.
            Ok(left) if left.file_type().is_socket() => fs::remove_file(&path)?,
            Ok(_) => return Err(Refused::NoSocket),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        // Until the next line the `umask` decides. A caller can be shut out for that moment.
        let socket = UnixListener::bind_addr(&address)?;
        fs::set_permissions(&path, Permissions::from_mode(SOCKET_MODE))?;
        Ok(socket)
    }
}

#[cfg(test)]
fn open(
    directory: &Path,
    owner: u32,
    group: u32,
    take: impl FnOnce(&File) -> Result<(), TryLockError>,
) -> Result<(UnixListener, File), Refused> {
    let held = lock(
        Directory {
            path: directory,
            owner,
            group,
        },
        take,
    )?;
    held.recheck()?;
    Ok((held.bind()?, held.held))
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
