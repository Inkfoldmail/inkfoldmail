//! Making the store (SCR-097, section 3).

use std::path::Path;

use super::fs::{Dir, Entry, Fs, StdFs};
use super::journal::{STORE_FILE, encode_store, read_store};
use super::{Budget, Error, Unread, write_new};

/// The store file has one name in `tmp` and in the root.
const STORE: &str = "store";

/// Makes the store in the directory `root`, which has to be there, under this name: 16 new random bytes. A call that
/// was broken off can be made again, also with another name.
///
/// # Errors
///
/// [`Error::NotEmpty`] if there is a store, or a file in `tmp` or `ready`: nothing was changed. [`Error::Locked`] if
/// the store is open. After any other error the call can be made again.
pub fn create(root: &Path, name: [u8; 16]) -> Result<(), Error> {
    make(&StdFs::lock(root)?, name)
}

pub(super) fn make(fs: &dyn Fs, name: [u8; 16]) -> Result<(), Error> {
    let unfinished = is_unfinished(fs)?;
    let has_store = fs.stat(Dir::Root, STORE.as_ref())?.is_some();
    let [has_tmp, has_ready] = [Dir::Tmp, Dir::Ready].map(|dir| fs.device(dir));
    let (has_tmp, has_ready) = (has_tmp?.is_some(), has_ready?.is_some());
    if has_store && !unfinished {
        return Err(Error::NotEmpty);
    }
    for (dir, is_there) in [(Dir::Tmp, has_tmp), (Dir::Ready, has_ready)] {
        if is_there {
            for entry in fs.list(dir)? {
                if dir == Dir::Ready || entry? != STORE {
                    return Err(Error::NotEmpty);
                }
            }
        }
    }
    if unfinished {
        // `store` first: where the two names are one file with one link, the other order would leave a damaged one.
        if has_store {
            fs.remove(Dir::Root, STORE)?;
        }
        fs.sync_dir(Dir::Root)?;
        fs.remove(Dir::Tmp, STORE)?;
        fs.sync_dir(Dir::Tmp)?;
    }
    for (dir, is_there) in [(Dir::Tmp, has_tmp), (Dir::Ready, has_ready)] {
        if !is_there {
            fs.make_dir(dir)?;
        }
    }
    fs.sync_dir(Dir::Root)?;
    write_new(fs, STORE, &encode_store(name))?;
    fs.rename(STORE, Dir::Root)?;
    fs.sync_dir(Dir::Root)?;
    Ok(fs.sync_dir(Dir::Tmp)?)
}

/// Whether [`make`] was broken off.
fn is_unfinished(fs: &dyn Fs) -> Result<bool, Error> {
    Ok(fs.stat(Dir::Tmp, STORE.as_ref())?.is_some())
}

/// The first two steps of a start: the store's name, and the two directories. Changes nothing.
pub(super) fn check_store(fs: &dyn Fs) -> Result<[u8; 16], Error> {
    if is_unfinished(fs)? {
        return Err(Error::Unfinished);
    }
    let name = match fs.stat(Dir::Root, STORE.as_ref())? {
        None => return Err(Error::NoStore),
        Some(Entry::Other) => return Err(Error::DamagedStore),
        Some(Entry::File(len)) => {
            let mut budget = Budget::of_file(len, STORE_FILE);
            read_store(fs.open(Dir::Root, STORE)?, len, &mut budget)
        }
    };
    let name = name.map_err(|unread| match unread {
        Unread::Damaged | Unread::BadLastLine => Error::DamagedStore,
        Unread::NewerVersion => Error::NewerStore,
        Unread::OverBudget => Error::OverBudget,
        Unread::Io(error) => Error::Io(error),
    })?;
    let [tmp, ready] = [Dir::Tmp, Dir::Ready].map(|dir| fs.device(dir));
    let (tmp, ready) = (tmp?, ready?);
    if tmp.is_none() || tmp != ready {
        return Err(Error::BadDirectory);
    }
    Ok(name)
}
