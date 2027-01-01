//! `inkfoldmail init vault --vault <dir>` (card T44e3; SCR-104, changes 7 and 9): the three folders of an
//! empty vault and its two databases.
//!
//! Everything is made in `<vault>/.init`, which is root's alone, then moved into place. The file that ends it,
//! `.init-done`, is made first, in `.init`, and renamed to `<vault>` last. While it lies in `.init` it is the
//! proof that what lies here is half made: a second run removes that by the names below and starts again.
//! Without the proof nothing is removed.
//!
//! Every folder above `<vault>` is root's and only root may write in it, so no other user can swap a name on the
//! way. `std` has no call that renames, makes or removes from an open folder: those go by name.
//!
//! No line that this module gives holds a name from the disk.

use crate::ids::{VAULT_AUTH, VAULT_CORE};
use inkfold_authsvc::database::AuthDb;
use inkfold_tenancy::system::Founding;
use std::error::Error;
use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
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
const ABOVE: &str = "inkfoldmail: init vault: every folder above the vault's folder has to be a folder of root's that \
     only root may write in, and no link";
const BUSY: &str = "inkfoldmail: init vault: another run holds the vault's folder";
const MADE_ALREADY: &str =
    "inkfoldmail: init vault: this vault is made already; nothing was changed";
const STRANGER: &str = "inkfoldmail: init vault: the folder holds something that init does not make; it has \
     to be empty but for lost+found, and nothing was removed";

/// The whole command.
pub(crate) fn run(vault: &Path) -> Result<u8, Box<dyn Error>> {
    // The owner of this folder is the user that the process acts as. It is there on Linux.
    let me = fs::metadata("/proc/self").ok().map(|found| found.uid());
    from_the_root(vault, OWNERS, me)?;
    Ok(0)
}

/// [`make`] with every folder above `<vault>` looked at.
fn from_the_root(vault: &Path, owners: Owners, me: Option<u32>) -> Result<(), Box<dyn Error>> {
    make(vault, owners, me, Path::new("/"), &mut || Ok(()))
}

/// Every refusal of what is found comes before the first write. `top` is the highest folder above `<vault>` that is
/// looked at: `/`, but for the tests, whose scratch folder lies in folders that are not theirs to choose.
/// `step` is called after each change, and before and after the lock, for the tests that stop or swap there.
fn make(
    vault: &Path,
    owners: Owners,
    me: Option<u32>,
    top: &Path,
    step: &mut dyn FnMut() -> io::Result<()>,
) -> Result<(), Box<dyn Error>> {
    if me != Some(owners.root.uid) {
        return Err(NOT_ROOT.into());
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let seconds = i64::try_from(now)?;
    // Without a final slash, which would follow a link.
    let vault: PathBuf = vault.components().collect();

    if !above_is_roots(&vault, top, owners.root)? {
        return Err(ABOVE.into());
    }
    match fs::symlink_metadata(&vault) {
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {
            make_vault(&vault, owners.root, step)?;
        }
        Err(error) => return Err(error.into()),
    }
    // Looked at after it is made, too.
    let found = fs::symlink_metadata(&vault)?;
    if !(found.is_dir() && found.uid() == owners.root.uid && mode(&found) == 0o755) {
        return Err(NOT_A_FOLDER.into());
    }
    step()?;
    // Two runs at once would remove each other's work. The lock ends with this function.
    let lock = File::open(&vault)?;
    lock.try_lock().map_err(|_| BUSY)?;
    let held = lock.metadata()?;
    if !same(&held, &found) {
        return Err(NOT_A_FOLDER.into());
    }
    // From here on, no change is made after the name has come to lead anywhere but to the locked folder.
    let step = &mut || {
        step()?;
        if same(&held, &fs::symlink_metadata(&vault)?) {
            Ok(())
        } else {
            Err(io::Error::other(NOT_A_FOLDER))
        }
    };
    step()?;

    remove(&leftovers(&vault)?, step)?;

    let init = vault.join(INIT);
    if !exists(&init)? {
        DirBuilder::new().mode(0o700).create(&init)?;
        step()?;
    }
    own(&init, owners.root, 0o700)?;
    sync(&vault)?;
    step()?;
    // Before anything that a later run may remove.
    let mark = init.join(DONE);
    if !exists(&mark)? {
        let mut new = OpenOptions::new();
        new.write(true).create_new(true).mode(0o600);
        new.open(&mark)?.sync_all()?;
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

/// Whether every folder above `vault`, up to `top`, is root's, and only root may write in it. From the top down,
/// so that no link is followed on the way to the next one. A path that is not below `top` has nothing that
/// could be looked at, and is refused.
fn above_is_roots(vault: &Path, top: &Path, root: Owner) -> io::Result<bool> {
    if !vault.starts_with(top) {
        return Ok(false);
    }
    let above: Vec<&Path> = vault
        .ancestors()
        .skip(1)
        .take_while(|folder| folder.starts_with(top))
        .collect();
    for folder in above.into_iter().rev() {
        let found = fs::symlink_metadata(folder)?;
        if !(found.is_dir() && found.uid() == root.uid && mode(&found) & 0o022 == 0) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn same(one: &Metadata, other: &Metadata) -> bool {
    (one.dev(), one.ino()) == (other.dev(), other.ino())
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
    DirBuilder::new().mode(0o755).create(&new)?;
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
    let opened = File::open(path)?;
    fchown(&opened, Some(owner.uid), Some(owner.gid))?;
    opened.set_permissions(Permissions::from_mode(mode))?;
    opened.sync_all()
}

fn sync(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}
