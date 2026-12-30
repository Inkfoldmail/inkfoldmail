//! The three sockets of this daemon (SCR-059, S1 to S4), one for each caller. The directory of a socket is the wall:
//! whoever may pass through it may connect. The deployment makes the directories; nobody here makes or repairs one.

use std::fs::{self, File, Permissions, TryLockError};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::Path;

use inkfold_obs::error;

use crate::callers::Role;

/// The parent of the three directories.
pub const RUN: &str = "/run/inkfoldmail";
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

/// One directory with one socket.
#[derive(Clone, Copy, Debug)]
pub struct Place {
    pub directory: &'static str,
    /// That of the caller.
    pub group: u32,
    /// Whom `serve` serves on it.
    pub serves: Option<Role>,
}

pub const PLACES: [Place; 3] = [
    Place {
        directory: "keyd-smtpd",
        group: EDGE_SMTPD,
        serves: Some(Role::EdgeSmtpd),
    },
    Place {
        directory: "keyd-out",
        group: EDGE_OUT,
        serves: Some(Role::EdgeOut),
    },
    // Nobody, until card T13f brings the frame of `edge-spool`.
    Place {
        directory: "keyd-spool",
        group: EDGE_SPOOL,
        serves: None,
    },
];

/// Binds the socket of each place under `run`, whose directories have to belong to `owner`, this daemon. The locks on
/// the directories are held until the process ends. If there are no sockets, the log says why, and the daemon must not
/// start.
pub fn bind(run: &Path, owner: u32, places: &[Place]) -> Option<Vec<(UnixListener, Option<Role>)>> {
    match open(run, owner, places, File::try_lock) {
        Ok((sockets, locks)) => {
            // Only the end of the process closes them. A daemon calls this once.
            std::mem::forget(locks);
            Some(sockets)
        }
        Err((directory, refused)) => {
            refused.log(directory);
            None
        }
    }
}

/// Why there are no sockets.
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
    fn log(&self, directory: &'static str) {
        match self {
            Self::BadDirectory => {
                error!(
                    "the directory of the socket is not as it must be",
                    directory = directory
                );
            }
            Self::Held => {
                error!(
                    "the directory of the socket is held by another process",
                    directory = directory
                );
            }
            Self::NoSocket => {
                error!(
                    "something that is no socket lies in the place of the socket",
                    directory = directory
                );
            }
            Self::PathTooLong => {
                error!("the path of the socket is too long", directory = directory);
            }
            Self::Io(error) => {
                error!(
                    "the system refuses the socket",
                    directory = directory,
                    os_error = error.raw_os_error().unwrap_or(0)
                );
            }
        }
    }
}

type Opened = (Vec<(UnixListener, Option<Role>)>, Vec<File>);

/// [`bind`] without the log. The locks are given back with the sockets. `lock` is a value, because no test can make a
/// file system refuse one.
fn open(
    run: &Path,
    owner: u32,
    places: &[Place],
    lock: impl Fn(&File) -> Result<(), TryLockError>,
) -> Result<Opened, (&'static str, Refused)> {
    // Every directory first: if one is wrong or held, no file in any of them is touched.
    let mut locks = Vec::new();
    for place in places {
        let held = hold(&run.join(place.directory), owner, place.group, &lock);
        locks.push(held.map_err(|refused| (place.directory, refused))?);
    }
    let mut sockets = Vec::new();
    for place in places {
        let socket = listen(&run.join(place.directory).join(NAME));
        let socket = socket.map_err(|refused| (place.directory, refused))?;
        sockets.push((socket, place.serves));
    }
    Ok((sockets, locks))
}

/// Checks the directory and locks it.
fn hold(
    directory: &Path,
    owner: u32,
    group: u32,
    lock: impl Fn(&File) -> Result<(), TryLockError>,
) -> Result<File, Refused> {
    check(directory, owner, group)?;
    let held = File::open(directory)?;
    lock(&held).map_err(|error| match error {
        TryLockError::WouldBlock => Refused::Held,
        TryLockError::Error(error) => Refused::Io(error),
    })?;
    // The lock has to be on the directory that lies there now, not on one that was there a moment ago.
    let locked = held.metadata()?;
    if check(directory, owner, group)? != (locked.dev(), locked.ino()) {
        return Err(Refused::BadDirectory);
    }
    Ok(held)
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

/// Binds the socket at `path`, in a directory whose lock is held.
fn listen(path: &Path) -> Result<UnixListener, Refused> {
    let address = SocketAddr::from_pathname(path).map_err(|_| Refused::PathTooLong)?;
    match fs::symlink_metadata(path) {
        // Nobody else serves this directory while the lock is held, so a crash left it.
        Ok(left) if left.file_type().is_socket() => fs::remove_file(path)?,
        Ok(_) => return Err(Refused::NoSocket),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    // Until the mode is set the `umask` decides. A caller can be shut out for that moment; nobody else gets in.
    let socket = UnixListener::bind_addr(&address)?;
    // As tokio needs it.
    socket.set_nonblocking(true)?;
    fs::set_permissions(path, Permissions::from_mode(SOCKET_MODE))?;
    Ok(socket)
}

#[cfg(test)]
pub mod tests;
