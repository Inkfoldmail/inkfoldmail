use std::ffi::OsStr;
use std::fmt;

use crate::Error;

const ENDING: &str = ".vsp";
/// The longest file name on the common Linux file systems.
const MAX_BYTES: usize = 255;

/// The file name of a record: lower-case ASCII letters, digits and `-`, then `.vsp`. It cannot leave its
/// directory, and one file has one spelling, also on a file system that ignores case.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(String);

impl Name {
    /// # Errors
    ///
    /// [`Error::BadName`] for any other text, or for more than 255 bytes.
    pub fn new(name: &str) -> Result<Self, Error> {
        let stem = name.strip_suffix(ENDING).ok_or(Error::BadName)?;
        let allowed = |byte: u8| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-');
        if stem.is_empty() || name.len() > MAX_BYTES || !stem.bytes().all(allowed) {
            return Err(Error::BadName);
        }
        Ok(Self(name.to_owned()))
    }

    pub(crate) fn from_os(name: &OsStr) -> Option<Self> {
        Self::new(name.to_str()?).ok()
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<OsStr> for Name {
    fn as_ref(&self) -> &OsStr {
        self.as_str().as_ref()
    }
}

/// Without the text: it holds an account id, and a `Debug` ends up in logs.
impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Name(..)")
    }
}
