use std::ffi::OsStr;
use std::fmt;

use crate::Error;

/// The file name of a record: its delivery id as 32 lower-case hexadecimal digits, `-`, its account in the
/// 8-4-4-4-12 form, and `.vsp`. It cannot leave its directory, and one pair of ids has one spelling, also on
/// a file system that ignores case.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(String);

impl Name {
    #[must_use]
    pub fn of(delivery_id: [u8; 16], account: [u8; 16]) -> Self {
        let digits = |id| format!("{:032x}", u128::from_be_bytes(id));
        let account = digits(account);
        Self(format!(
            "{}-{}-{}-{}-{}-{}.vsp",
            digits(delivery_id),
            &account[..8],
            &account[8..12],
            &account[12..16],
            &account[16..20],
            &account[20..]
        ))
    }

    /// The 16 bytes of the delivery id and the 16 of the account.
    #[must_use]
    pub fn ids(&self) -> [u8; 32] {
        let mut ids = [0; 32];
        let digits = self.0.bytes().filter(|byte| *byte != b'-');
        // The 64 digits come before the ending.
        for (at, digit) in (0..64).zip(digits) {
            let value = match digit {
                b'0'..=b'9' => digit - b'0',
                _ => digit - b'a' + 10,
            };
            ids[at / 2] = ids[at / 2] << 4 | value;
        }
        ids
    }

    /// The name with these [`Name::ids`].
    pub(crate) fn of_ids(ids: &[u8; 32]) -> Self {
        let half = |from: usize| std::array::from_fn(|at| ids[from + at]);
        Self::of(half(0), half(16))
    }

    /// A text that is exactly what [`Name::of`] writes for some pair of ids.
    pub(crate) fn new(name: &str) -> Result<Self, Error> {
        let stem = name.strip_suffix(".vsp").ok_or(Error::BadName)?;
        let fits = |(at, byte)| match at {
            32 | 41 | 46 | 51 | 56 => byte == b'-',
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        };
        if stem.len() != 69 || !stem.bytes().enumerate().all(fits) {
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
