//! `inkfoldmail init vault --vault <dir>` (card T44e3; SCR-104, changes 7 and 9): the three folders of an
//! empty vault and its two databases.
//!
//! Everything is made in `<vault>/.init`, which is root's alone, then moved into place. The file that ends it,
//! `.init-done`, is made first, in `.init`, and renamed to `<vault>` last. While it lies in `.init` it is the
//! proof that what lies here is half made: a second run removes that by the names below and starts again.
//! Without the proof nothing is removed.
//!
//! No line that this module gives holds a name from the disk.

use crate::ids::{VAULT_AUTH, VAULT_CORE};
use inkfold_authsvc::database::AuthDb;
use inkfold_tenancy::system::Founding;
use std::error::Error;
use std::ffi::OsString;
use std::fs::{self, File, Metadata, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(test)]
mod tests;

/// A user and its group.
#[derive(Clone, Copy)]
struct Owner {
    uid: u32,
    gid: u32,
}

impl Owner {
    /// The group has the number of the user (SCR-074, part 3).
    const fn of(id: u32) -> Self {
        Self { uid: id, gid: id }
    }
}

/// Whose the files become. A value, so that tests run without root.
#[derive(Clone, Copy)]
struct Owners {
    root: Owner,
    core: Owner,
    auth: Owner,
}

const OWNERS: Owners = Owners {
    root: Owner::of(0),
    core: Owner::of(VAULT_CORE),
    auth: Owner::of(VAULT_AUTH),
};

/// What `<vault>` gets. `backup` is last, as in [`is_leftover`] and in the order of the moves.
const MADE: [&str; 3] = ["data", "auth", "backup"];
const IN_DATA: [&str; 3] = ["accounts", "tls", "snapshots"];
/// The folder of each database, and its name.
const DATABASES: [(&str, &str); 2] = [("data", "system.db"), ("auth", "auth.db")];
/// A database, and `SQLite`'s files beside one that was being made.
const SIDES: [&str; 4] = ["", "-wal", "-shm", "-journal"];
const INIT: &str = ".init";
const DONE: &str = ".init-done";

const NOT_ROOT: &str = "inkfoldmail: init vault: run it as root";
const NOT_A_FOLDER: &str = "inkfoldmail: init vault: the vault's folder has to be a folder of root's with mode 0755, and no link";
const BUSY: &str = "inkfoldmail: init vault: another run holds the vault's folder";
const MADE_ALREADY: &str =
    "inkfoldmail: init vault: this vault is made already; nothing was changed";
const STRANGER: &str = "inkfoldmail: init vault: the folder holds something that init does not make; it has \
     to be empty but for lost+found, and nothing was removed";

/// The whole command.
pub(crate) fn run(vault: &Path) -> Result<u8, Box<dyn Error>> {
    // The owner of this folder is the user that the process acts as. It is there on Linux.
    let me = fs::metadata("/proc/self").ok().map(|found| found.uid());
    make(vault, OWNERS, me, &mut || Ok(()))?;
    Ok(0)
}

/// Every refusal comes before the first write. `step` is called after each change, for the tests that stop
/// there.
fn make(
    vault: &Path,
    owners: Owners,
    me: Option<u32>,
    step: &mut dyn FnMut() -> io::Result<()>,
) -> Result<(), Box<dyn Error>> {
    if me != Some(owners.root.uid) {
        return Err(NOT_ROOT.into());
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let seconds = i64::try_from(now)?;
    // Without a final slash, which would follow a link.
    let vault: PathBuf = vault.components().collect();

    match fs::symlink_metadata(&vault) {
        Ok(found) if found.is_dir() && found.uid() == owners.root.uid && mode(&found) == 0o755 => {}
        Ok(_) => return Err(NOT_A_FOLDER.into()),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            make_vault(&vault, owners.root, step)?;
        }
        Err(error) => return Err(error.into()),
    }
    // Two runs at once would remove each other's work. The lock ends with this function.
    let lock = File::open(&vault)?;
    lock.try_lock().map_err(|_| BUSY)?;

    remove(&leftovers(&vault)?, step)?;

    let init = vault.join(INIT);
    if !exists(&init)? {
        fs::create_dir(&init)?;
        step()?;
    }
    own(&init, owners.root, 0o700)?;
    sync(&vault)?;
    step()?;
    // Before anything that a later run may remove.
    let mark = init.join(DONE);
    if !exists(&mark)? {
        File::create_new(&mark)?.sync_all()?;
        sync(&init)?;
        step()?;
    }

    let [data, auth, backup] = MADE.map(|name| init.join(name));
    let folders = IN_DATA.map(|name| data.join(name));
    for folder in [&data, &auth, &backup].into_iter().chain(&folders) {
        fs::create_dir(folder)?;
        step()?;
    }
    let (system, logins) = (data.join("system.db"), auth.join("auth.db"));
    drop(Founding::create(&system, seconds)?);
    step()?;
    AuthDb::create(&logins, now)?;
    step()?;
    // What lies in a folder comes before the folder, so that its sync holds the entries.
    let [accounts, tls, snapshots] = &folders;
    for (path, owner, mode) in [
        (&system, owners.core, 0o600),
        (&logins, owners.auth, 0o600),
        (accounts, owners.core, 0o700),
        (tls, owners.core, 0o700),
        (snapshots, owners.core, 0o700),
        (&data, owners.core, 0o755),
        (&auth, owners.auth, 0o700),
        (&backup, owners.root, 0o700),
    ] {
        own(path, owner, mode)?;
        step()?;
    }
    sync(&init)?;

    for name in MADE {
        fs::rename(init.join(name), vault.join(name))?;
        step()?;
    }
    sync(&init)?;
    sync(&vault)?;
    // One rename makes the vault finished and takes the proof away.
    fs::rename(&mark, vault.join(DONE))?;
    sync(&vault)?;
    step()?;
    // The vault is made. An empty `.init` that stays does no harm.
    fs::remove_dir(&init).ok();
    Ok(())
}

/// Removes each path with the call for its kind, which takes nothing else with it: a folder that holds
/// something ends the run.
fn remove(list: &[(PathBuf, bool)], step: &mut dyn FnMut() -> io::Result<()>) -> io::Result<()> {
    for (path, is_folder) in list {
        if *is_folder {
            fs::remove_dir(path)?;
        } else {
            fs::remove_file(path)?;
        }
        // Each removal is on the disk before the next one, so that `.init` cannot be lost before the rest.
        if let Some(parent) = path.parent() {
            sync(parent)?;
        }
        step()?;
    }
    Ok(())
}

/// Makes `<vault>` under another name and renames it, so that it never stands there with another mode: a
/// later run would have to refuse it.
fn make_vault(
    vault: &Path,
    root: Owner,
    step: &mut dyn FnMut() -> io::Result<()>,
) -> Result<(), Box<dyn Error>> {
    let (Some(parent), Some(name)) = (vault.parent(), vault.file_name()) else {
        return Err(NOT_A_FOLDER.into());
    };
    let mut new = OsString::from(name);
    new.push(".init-new");
    let new = parent.join(new);
    match fs::symlink_metadata(&new) {
        Ok(found) if found.is_dir() && found.uid() == root.uid => {
            // Only an empty folder can be removed like this.
            fs::remove_dir(&new).map_err(|_| STRANGER)?;
        }
        Ok(_) => return Err(STRANGER.into()),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    fs::create_dir(&new)?;
    step()?;
    own(&new, root, 0o755)?;
    step()?;
    fs::rename(&new, vault)?;
    sync(parent)?;
    step()?;
    Ok(())
}

/// What an earlier run left, in the order in which it can be removed. `.init` itself stays. Only looks.
///
/// # Errors
///
/// When the vault is made already, or anything is there that no run of this command leaves.
fn leftovers(vault: &Path) -> Result<Vec<(PathBuf, bool)>, Box<dyn Error>> {
    let init = vault.join(INIT);
    if exists(&vault.join(DONE))? {
        return Err(MADE_ALREADY.into());
    }
    // A link or a folder under that name is refused below.
    let half_made = fs::symlink_metadata(init.join(DONE)).is_ok_and(|found| found.is_file());
    for (path, name, found) in entries(vault)? {
        let ours = match name.as_str() {
            "lost+found" | INIT => found.is_dir(),
            name => half_made && MADE.contains(&name) && is_leftover(&path, name)?,
        };
        if !ours {
            return Err(STRANGER.into());
        }
    }
    if fs::symlink_metadata(&init).is_ok_and(|found| found.is_dir()) {
        for (path, name, found) in entries(&init)? {
            let ours = if name == DONE {
                found.is_file()
            } else {
                half_made && MADE.contains(&name.as_str()) && is_leftover(&path, &name)?
            };
            if !ours {
                return Err(STRANGER.into());
            }
        }
    }
    Ok(own_names(vault)?)
}

/// What is there of the names that this command makes, in the order of removal. By these names and no walk.
fn own_names(vault: &Path) -> io::Result<Vec<(PathBuf, bool)>> {
    let mut list = Vec::new();
    for base in [vault, &vault.join(INIT)] {
        let files = DATABASES.iter().flat_map(|(folder, file)| {
            SIDES.map(|end| (base.join(folder).join(format!("{file}{end}")), false))
        });
        let folders = IN_DATA
            .map(|name| base.join("data").join(name))
            .into_iter()
            .chain(MADE.map(|name| base.join(name)))
            .map(|path| (path, true));
        for (path, is_folder) in files.chain(folders) {
            if exists(&path)? {
                list.push((path, is_folder));
            }
        }
    }
    Ok(list)
}

/// Whether this is the folder `name` of [`MADE`] with nothing in it that this command does not make.
fn is_leftover(folder: &Path, name: &str) -> io::Result<bool> {
    if !fs::symlink_metadata(folder)?.is_dir() {
        return Ok(false);
    }
    let database = |file: &str| {
        DATABASES.iter().any(|(folder, database)| {
            *folder == name
                && file
                    .strip_prefix(database)
                    .is_some_and(|end| SIDES.contains(&end))
        })
    };
    for (path, entry, found) in entries(folder)? {
        let ours = match name {
            "data" if IN_DATA.contains(&entry.as_str()) => {
                found.is_dir() && entries(&path)?.is_empty()
            }
            _ => found.is_file() && database(&entry),
        };
        if !ours {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The entries of a folder, without following a link. A name that is not UTF-8 is none of ours.
fn entries(folder: &Path) -> io::Result<Vec<(PathBuf, String, Metadata)>> {
    fs::read_dir(folder)?
        .map(|entry| {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            Ok((entry.path(), name, entry.metadata()?))
        })
        .collect()
}

/// Whether anything is at the path, a dead link too.
fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn mode(found: &Metadata) -> u32 {
    found.mode() & 0o7777
}

/// Owner and mode, on the disk. The owner first: a change of owner can take mode bits away.
fn own(path: &Path, owner: Owner, mode: u32) -> io::Result<()> {
    chown(path, Some(owner.uid), Some(owner.gid))?;
    fs::set_permissions(path, Permissions::from_mode(mode))?;
    sync(path)
}

fn sync(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}
