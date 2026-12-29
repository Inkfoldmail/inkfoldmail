//! The list of the records of one message (SCR-050): `"VSI1" | entry × n | blake3`, with 32 bytes for each
//! entry. It is in `tmp` for as long as its message is not stored whole.

use std::ffi::OsStr;
use std::fmt;
use std::io::Read;

use crate::format::read_some;
use crate::{Budget, Error, Name};

const MAGIC: [u8; 4] = *b"VSI1";
const ENTRY: usize = 32;
const AROUND: usize = MAGIC.len() + blake3::OUT_LEN;
/// The most records of a message: 100 recipients (B5.1), and one record for each account (B5.2).
pub(crate) const MAX_RECORDS: usize = 100;
/// The bytes of the longest list.
pub(crate) const MAX_LEN: usize = AROUND + ENTRY * MAX_RECORDS;

/// The file name of a list in `tmp`: that of its first record, with `.vsi` in place of `.vsp`.
#[derive(Clone, PartialEq, Eq)]
pub struct ListName {
    first: Name,
    text: String,
}

impl ListName {
    pub(crate) fn of(first: Name) -> Self {
        let text = first.as_str().replace(".vsp", ".vsi");
        Self { first, text }
    }

    pub(crate) fn from_os(name: &OsStr) -> Option<Self> {
        let stem = name.to_str()?.strip_suffix(".vsi")?;
        Name::new(&format!("{stem}.vsp")).ok().map(Self::of)
    }

    pub(crate) fn first(&self) -> &Name {
        &self.first
    }

    /// The name, for the alert to the operator and for nothing else: it holds an account id, so it never goes
    /// into a log. This is the only way it leaves the crate.
    #[must_use]
    pub fn for_operator_alert(&self) -> &str {
        &self.text
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.text
    }
}

/// Without the text, as [`Name`].
impl fmt::Debug for ListName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ListName(..)")
    }
}

/// The bytes of the list of these records. Not for callers: public for the fuzz target.
#[doc(hidden)]
pub fn encode_list<'a>(records: impl Iterator<Item = &'a Name>) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.extend(records.flat_map(Name::ids));
    let hash = blake3::hash(&bytes);
    bytes.extend(hash.as_bytes());
    bytes
}

/// Reads a list of `len` bytes whose name says that `first` is its first record. A length that no list has is
/// refused before `open` is called. Not for callers: public for the fuzz target.
///
/// # Errors
///
/// [`Error::Damaged`] if the list is not whole. Any other error says nothing about it.
#[doc(hidden)]
pub fn read_list<R: Read>(
    open: impl FnOnce() -> Result<R, Error>,
    len: u64,
    first: &Name,
    budget: &mut Budget,
) -> Result<Vec<Name>, Error> {
    let len = usize::try_from(len).map_err(|_| Error::Damaged)?;
    let entries = len.checked_sub(AROUND).ok_or(Error::Damaged)?;
    if entries % ENTRY != 0 || !(2..=MAX_RECORDS).contains(&(entries / ENTRY)) {
        return Err(Error::Damaged);
    }
    budget.charge(len)?;
    let mut file = open()?;
    // One byte more than the length, to see that the file ends there.
    let mut bytes = vec![0; len + 1];
    let mut done = 0;
    while done < bytes.len() {
        match read_some(&mut file, &mut bytes[done..])? {
            0 => break,
            read => done += read,
        }
    }
    if done != len {
        return Err(Error::Damaged);
    }
    bytes.truncate(len);
    let (hashed, hash) = bytes.split_at(MAGIC.len() + entries);
    let ids = hashed.strip_prefix(&MAGIC).ok_or(Error::Damaged)?;
    if blake3::hash(hashed).as_bytes() != hash {
        return Err(Error::Damaged);
    }
    let names: Vec<Name> = ids.as_chunks().0.iter().map(Name::of_ids).collect();
    if names.first() != Some(first) {
        return Err(Error::Damaged);
    }
    Ok(names)
}
