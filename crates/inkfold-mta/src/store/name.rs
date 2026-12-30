use std::ffi::OsStr;
use std::fmt;

/// A submission: its id and its account. The same id under two accounts is two submissions.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id {
    pub submission: [u8; 16],
    pub account: [u8; 16],
}

/// Without the ids: a `Debug` ends up in logs.
impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Id(..)")
    }
}

/// What the names of the files of one submission say. They differ only in the ending.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileName {
    pub number: u64,
    pub id: Id,
}

/// Without the ids, as [`Id`].
impl fmt::Debug for FileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileName(..)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Parcel,
    Journal,
    Mark,
}

impl FileName {
    /// `<number>-<submission id>-<account>` and the ending.
    pub(super) fn file(&self, kind: Kind) -> String {
        let account = format!("{:032x}", u128::from_be_bytes(self.id.account));
        format!(
            "{:016x}-{:032x}-{}-{}-{}-{}-{}.{}",
            self.number,
            u128::from_be_bytes(self.id.submission),
            &account[..8],
            &account[8..12],
            &account[12..16],
            &account[16..20],
            &account[20..],
            match kind {
                Kind::Parcel => "vop",
                Kind::Journal => "voj",
                Kind::Mark => "vol",
            }
        )
    }

    /// A text that is exactly what [`FileName::file`] writes.
    pub(super) fn parse(text: &OsStr) -> Option<(Self, Kind)> {
        let text = text.to_str()?;
        let (stem, ending) = text.split_once('.')?;
        let kind = match ending {
            "vop" => Kind::Parcel,
            "voj" => Kind::Journal,
            "vol" => Kind::Mark,
            _ => return None,
        };
        let (number, ids) = stem.split_once('-')?;
        let (submission, account) = ids.split_once('-')?;
        let id = |digits: &str| Some(u128::from_str_radix(digits, 16).ok()?.to_be_bytes());
        let name = Self {
            number: u64::from_str_radix(number, 16).ok()?,
            id: Id {
                submission: id(submission)?,
                account: id(&account.replace('-', ""))?,
            },
        };
        (name.file(kind) == text).then_some((name, kind))
    }
}

/// A file of the store that an error is about.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StoredFile {
    pub(super) name: FileName,
    pub(super) kind: Kind,
}

impl StoredFile {
    /// The name, for the alert to the operator and for nothing else: it holds an account id, so it never goes
    /// into a log. This is the only way it leaves the store as a text.
    #[must_use]
    pub fn for_operator_alert(&self) -> String {
        self.name.file(self.kind)
    }

    /// What [`super::mark`] takes.
    #[must_use]
    pub fn submission(&self) -> FileName {
        self.name
    }
}

/// Without the text, as [`Id`].
impl fmt::Debug for StoredFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoredFile(..)")
    }
}
