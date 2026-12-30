//! A door and a store for the tests, which record every call.

use std::io::Read;
use std::sync::Mutex;

use crate::ports::{AccountId, BlobId, Door, Opened, Refusal, Store, Stored};

pub const MINE: AccountId = AccountId([0xa1; 16]);
pub const OTHER: AccountId = AccountId([0xb2; 16]);
/// The id of every blob that [`FakeStore`] takes.
pub const NEW_BLOB: BlobId = BlobId([0xc3; 16]);

/// What a request calls this account. Not the account's own id, so that a test sees which of the two the
/// store was given.
pub fn named(AccountId(id): AccountId) -> AccountId {
    AccountId(id.map(|byte| !byte))
}

pub struct FakeDoor {
    account: Option<AccountId>,
    asked: Mutex<Vec<AccountId>>,
}

impl FakeDoor {
    /// The caller is a device of this account.
    pub fn of(account: AccountId) -> Self {
        Self {
            account: Some(account),
            asked: Mutex::default(),
        }
    }

    pub fn without_device() -> Self {
        Self {
            account: None,
            asked: Mutex::default(),
        }
    }

    pub fn asked(&self) -> Vec<AccountId> {
        self.asked.lock().unwrap().clone()
    }
}

impl Door for FakeDoor {
    fn enter(&self, name: AccountId) -> Result<AccountId, Refusal> {
        self.asked.lock().unwrap().push(name);
        let account = self.account.ok_or(Refusal::NoDevice)?;
        if name == named(account) {
            Ok(account)
        } else {
            Err(Refusal::NotYourAccount)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    Put(AccountId),
    Open(AccountId, BlobId),
}

/// What the store has got of one body.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Got {
    pub bytes: u64,
    /// It has seen the end, so it may commit. Without this it has given no id.
    pub ended: bool,
}

type Step = Box<dyn Fn() -> Result<(), Refusal> + Send + Sync>;

pub struct FakeStore {
    /// Those that an email names. A blob of `put` is none of them.
    pub blobs: Vec<(AccountId, BlobId, &'static [u8])>,
    /// Instead of `blobs`.
    pub opens: Option<Box<dyn Fn() -> Result<Opened, Refusal> + Send + Sync>>,
    /// Runs inside `put`, before the first byte.
    pub first: Step,
    /// Runs inside `put`, after each piece.
    pub each: Step,
    /// Runs inside `put`, after the body.
    pub then: Step,
    pub calls: Mutex<Vec<Call>>,
    /// One for each body, once it has ended in any way.
    pub got: Mutex<Vec<Got>>,
}

impl Default for FakeStore {
    fn default() -> Self {
        Self {
            blobs: Vec::new(),
            opens: None,
            first: Box::new(|| Ok(())),
            each: Box::new(|| Ok(())),
            then: Box::new(|| Ok(())),
            calls: Mutex::default(),
            got: Mutex::default(),
        }
    }
}

impl FakeStore {
    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    fn take(&self, body: &mut dyn Read, most: u64, got: &mut Got) -> Result<(), Refusal> {
        (self.first)()?;
        let mut piece = vec![0; 0x1_0000];
        loop {
            let read = body.read(&mut piece).map_err(|_| Refusal::BodyFailed)?;
            if read == 0 {
                got.ended = true;
                return Ok(());
            }
            got.bytes += u64::try_from(read).unwrap();
            if got.bytes > most {
                return Err(Refusal::TooLarge);
            }
            (self.each)()?;
        }
    }
}

impl Store for FakeStore {
    /// Reads as `inkfold-store` does: in pieces, on past the limit, and holding one piece at a time.
    fn put(&self, account: AccountId, body: &mut dyn Read, most: u64) -> Result<Stored, Refusal> {
        self.calls.lock().unwrap().push(Call::Put(account));
        let mut got = Got::default();
        let answer = self.take(body, most, &mut got);
        self.got.lock().unwrap().push(got);
        answer?;
        (self.then)()?;
        Ok(Stored {
            blob: NEW_BLOB,
            size: got.bytes,
        })
    }

    fn open(&self, account: AccountId, blob: BlobId) -> Result<Opened, Refusal> {
        self.calls.lock().unwrap().push(Call::Open(account, blob));
        if let Some(opens) = &self.opens {
            return opens();
        }
        let mut blobs = self.blobs.iter();
        let found = blobs.find(|(owner, id, _)| (*owner, *id) == (account, blob));
        let (_, _, bytes) = found.ok_or(Refusal::NoSuchBlob)?;
        Ok((u64::try_from(bytes.len()).unwrap(), Box::new(*bytes)))
    }
}
