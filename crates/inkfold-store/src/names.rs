//! Every file and directory name of the store (SCR-032).

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AccountUuid(pub [u8; 16]);

/// 128 random bits, made by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlobId(pub [u8; 16]);

pub(crate) struct AccountPaths {
    pub account: PathBuf,
    pub blobs: PathBuf,
    pub tmp: PathBuf,
}

pub(crate) struct BlobPaths {
    pub tmp: PathBuf,
    /// `<aa>`, which holds `second`.
    pub first: PathBuf,
    /// `<aa>/<bb>`, which holds `file`.
    pub second: PathBuf,
    pub file: PathBuf,
}

impl AccountPaths {
    pub fn new(data: &Path, AccountUuid(id): AccountUuid) -> Self {
        let id = hex(id);
        let uuid = format!(
            "{}-{}-{}-{}-{}",
            &id[..8],
            &id[8..12],
            &id[12..16],
            &id[16..20],
            &id[20..]
        );
        let account = data.join("accounts").join(uuid);
        let blobs = account.join("blobs");
        let tmp = blobs.join("tmp");
        Self {
            account,
            blobs,
            tmp,
        }
    }

    pub fn blob(&self, BlobId(id): BlobId) -> BlobPaths {
        let name = hex(id);
        let first = self.blobs.join(&name[..2]);
        let second = first.join(&name[2..4]);
        BlobPaths {
            tmp: self.tmp.join(&name),
            file: second.join(&name),
            first,
            second,
        }
    }
}

/// `<data>/accounts/<uuid>/account.db`, for whoever opens the connections.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "vault-core gives it to the pool (card T20d)")
)]
pub(crate) fn database_path(data: &Path, a: AccountUuid) -> PathBuf {
    AccountPaths::new(data, a).account.join("account.db")
}

fn hex(id: [u8; 16]) -> String {
    format!("{:032x}", u128::from_be_bytes(id))
}

/// The id that this name is written for, if this crate writes such a name.
pub(crate) fn blob_id(name: &OsStr) -> Option<BlobId> {
    let id = u128::from_str_radix(name.to_str()?, 16).ok()?.to_be_bytes();
    // The parser also takes capitals, a sign and fewer digits.
    (name == hex(id).as_str()).then_some(BlobId(id))
}

/// Whether this is the name of an `<aa>` or a `<bb>`.
pub(crate) fn is_byte(name: &OsStr) -> bool {
    let byte = name
        .to_str()
        .and_then(|name| u8::from_str_radix(name, 16).ok());
    byte.is_some_and(|byte| name == format!("{byte:02x}").as_str())
}
