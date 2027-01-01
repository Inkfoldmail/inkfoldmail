//! Every way to an account's data (INV-11): [`MessageStore::account`] for its own user, and the calls without a
//! user that the CEO allowed: the four calls of SCR-038, decision 6, and *due*, *begin*, *read* and *settle* on
//! the queue of outgoing mail (SCR-005, SCR-096).
//!
//! None of those gives out anything of an account but outcome codes and counts, with the exceptions that are
//! written down: *insert a delivery* also gives the account's push handles with the ids of their devices, and
//! only when it has just stored a new message in the Inbox (SCR-077); what the queue gives, SCR-005 says.
//!
//! `vault-core` alone may call `made_by_vault_core`, and `cargo xtask check-layers` says who may name the types.
//! No value of the seven types can be written outside this file. What does not compile below fails for that
//! reason only, as this shows, which has the same names and compiles:
//!
//! ```
//! use std::sync::Arc;
//! use inkfold_store::{AccountHandle, AccountStore, AccountUuid, AuthContext, MessageStore};
//! use inkfold_store::{CreateAccount, InsertDelivery, OutboundQueue, SetQuotaLimit, SweepAccount};
//! type Random = Box<dyn Fn() -> Option<[u8; 16]> + Send + Sync>;
//! fn auth(account: AccountUuid) -> AuthContext { AuthContext::made_by_vault_core(account) }
//! fn handle(store: Arc<AccountStore>, account: AccountUuid) -> Option<AccountHandle> {
//!     store.account(account, &auth(account)).ok()
//! }
//! fn insert(store: Arc<AccountStore>, random: Random) -> InsertDelivery {
//!     InsertDelivery::made_by_vault_core(store, random)
//! }
//! fn create(store: Arc<AccountStore>) -> CreateAccount { CreateAccount::made_by_vault_core(store) }
//! fn sweep(store: Arc<AccountStore>) -> SweepAccount { SweepAccount::made_by_vault_core(store) }
//! fn limit(store: Arc<AccountStore>) -> SetQuotaLimit { SetQuotaLimit::made_by_vault_core(store) }
//! fn queue(store: Arc<AccountStore>) -> OutboundQueue { OutboundQueue::made_by_vault_core(store) }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::SystemTime;

use crate::database::{
    AccountStore, AliasLabel, Begin, Changes, Created, Delivery, Device, Edit, EmailRefused,
    EmailSet, Emails, Filter, FirstKeys, Inserted, ItemType, Joined, Keys, KeysNow, KeysPatch,
    LimitSet, Listed, MailboxRefused, MailboxSet, Mailboxes, Message, NewDevice, OutboundRow,
    PushHandle, Role, SetDone, Settle, Submission, SubmissionSet, SubmissionSetDone, Sweeping,
    Thread, Usage,
};
use crate::{AccountUuid, BlobId, Budget, StoreError};

/// Who is signed in: one account, and no role.
///
/// ```compile_fail,E0451
/// use inkfold_store::{AccountUuid, AuthContext};
/// fn auth(account: AccountUuid) -> AuthContext { AuthContext { account } }
/// ```
pub struct AuthContext {
    account: AccountUuid,
}

impl AuthContext {
    /// `account` comes from a checked token, or from a verified invite or recovery key.
    #[must_use]
    pub fn made_by_vault_core(account: AccountUuid) -> Self {
        Self { account }
    }
}

impl fmt::Debug for AuthContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthContext")
    }
}

/// The one way from a user to an account (spec B5.5).
pub trait MessageStore: Send + Sync {
    /// The account `id`, if it is the one of `auth`.
    ///
    /// # Errors
    /// [`StoreError::NotYourAccount`], whether that account exists or not. Otherwise why the own account
    /// cannot be used now.
    fn account(&self, id: AccountUuid, auth: &AuthContext) -> Result<AccountHandle, StoreError>;
}

impl MessageStore for Arc<AccountStore> {
    fn account(&self, id: AccountUuid, auth: &AuthContext) -> Result<AccountHandle, StoreError> {
        // Before the disk is touched, so that the answer tells nothing about the account.
        if id != auth.account {
            return Err(StoreError::NotYourAccount);
        }
        self.usage(id)?;
        Ok(AccountHandle {
            store: Self::clone(self),
            account: id,
        })
    }
}

/// The account of the signed-in user. It holds no connection: each call takes one and gives it back.
///
/// Any call can also fail with [`StoreError::Busy`] or another failure of the account's database.
///
/// ```compile_fail,E0451
/// use std::sync::Arc;
/// use inkfold_store::{AccountHandle, AccountStore, AccountUuid};
/// fn handle(store: Arc<AccountStore>, account: AccountUuid) -> AccountHandle {
///     AccountHandle { store, account }
/// }
/// ```
pub struct AccountHandle {
    store: Arc<AccountStore>,
    account: AccountUuid,
}

impl AccountHandle {
    /// The changes after the state `since`, up to `max` of them and one more, which tells that there is more.
    ///
    /// # Errors
    /// [`StoreError::CannotCalculateChanges`]
    pub fn changes(
        &self,
        of: ItemType,
        since: i64,
        max: NonZeroUsize,
    ) -> Result<Changes, StoreError> {
        self.store.changes(self.account, of, since, max)
    }

    /// # Errors
    /// [`StoreError::NoSuchMessage`]
    pub fn message(&self, id: i64) -> Result<Message, StoreError> {
        self.store.message(self.account, id)
    }

    /// The encrypted body of a message.
    ///
    /// # Errors
    /// [`StoreError::NoSuchMessage`], and [`StoreError::NoSuchBlob`] if its file is lost.
    pub fn body(&self, id: i64) -> Result<Box<dyn Read>, StoreError> {
        self.store.body(self.account, id)
    }

    /// The length of a blob that a message of this account has, and its bytes.
    ///
    /// The bytes are ciphertext. A reader that was given out is not cut off when the user is signed out, and a
    /// sweep or a deletion meanwhile does not take the open file away.
    ///
    /// # Errors
    /// [`StoreError::NoSuchBlob`] if no message of this account has it, whatever else it is. [`StoreError::Disk`]
    /// with `NotFound` if a message has it and its file is lost.
    pub fn blob(&self, id: BlobId) -> Result<(u64, Box<dyn Read + Send>), StoreError> {
        self.store.blob(self.account, id)
    }

    /// # Errors
    /// Only those of every call.
    pub fn usage(&self) -> Result<Usage, StoreError> {
        self.store.usage(self.account)
    }

    /// Makes the inbox or the junk mailbox and returns its id. `enc_name` has 1 to 1,024 bytes, stored as
    /// they are.
    ///
    /// # Errors
    /// [`StoreError::NameLength`] and [`StoreError::MailboxExists`]. After any other error the mailbox may be there all the same.
    pub fn add_mailbox(&self, role: Role, enc_name: &[u8]) -> Result<i64, StoreError> {
        self.store.add_mailbox(self.account, role, enc_name)
    }

    /// All mailboxes, and the state that they belong to.
    ///
    /// It reads every row. What bounds their number is [`MailboxSet::most`], which the caller gives with each
    /// [`set_mailboxes`](Self::set_mailboxes): 256 by SCR-061. The store has no limit of its own.
    ///
    /// # Errors
    /// Only those of every call.
    pub fn mailboxes(&self) -> Result<Mailboxes, StoreError> {
        self.store.mailboxes(self.account)
    }

    /// Creates, then updates, then destroys mailboxes, all in one transaction. A refused entry changes nothing
    /// and does not stop the others.
    ///
    /// The store checks only the length of each `enc_name`. The caller checks `role`, `sort` (0 to 2^31 − 1, SCR-061)
    /// and the number of entries, and gives an id once in `destroy`.
    ///
    /// `answer` sees what was done before it is committed. With `None` from it nothing is done, and the call
    /// gives `Ok(None)`. It runs while the account is locked, so it must not call the store: that would wait
    /// for itself.
    ///
    /// # Errors
    /// [`StoreError::NameLength`] for any name that has not 1 to 1,024 bytes, and [`StoreError::StateMismatch`].
    /// After [`StoreError::CommitFailed`] everything may be done or nothing: read the state again. After any
    /// other error nothing is done.
    pub fn set_mailboxes<T>(
        &self,
        set: &MailboxSet<'_>,
        answer: impl FnOnce(&SetDone<MailboxRefused>) -> Option<T>,
    ) -> Result<Option<T>, StoreError> {
        self.store.set_mailboxes(self.account, set, answer)
    }

    /// What is stored of these messages, and the state that it belongs to. An id that is not in the result was not
    /// found. `pkesk` and `envelope` say whether those two fields are asked for.
    ///
    /// `most` is what those two may take together as base64url, over all messages: the caller gives 8,388,608
    /// (SCR-061, 3.2). It bounds the memory of the call, but for a call with one id, which always passes: there
    /// the bound is what the delivery was allowed. The other fields of a message are not counted:
    /// they are small while the caller of [`set_emails`](Self::set_emails) keeps to the five keywords of SCR-061.
    ///
    /// # Errors
    /// [`StoreError::TooLarge`] for more than 256 ids, and for more than `most`.
    pub fn emails(
        &self,
        ids: &BTreeSet<i64>,
        pkesk: bool,
        envelope: bool,
        most: u64,
    ) -> Result<Emails, StoreError> {
        self.store.emails(self.account, ids, pkesk, envelope, most)
    }

    /// The ids of the messages that `filter` lets through, by hour and then by id: newest first, or with `ascending`
    /// oldest first. The first `position` of them are left out. `total` asks how many there are.
    ///
    /// Left to the caller: `limit`, which bounds the ids that are held in memory, 256 by SCR-061. The store takes any
    /// number. Any `position` is allowed too, and the further it is, the longer the call takes. A `total` reads the
    /// index of the whole account or mailbox.
    ///
    /// # Errors
    /// Only those of every call.
    pub fn query(
        &self,
        filter: &Filter<'_>,
        ascending: bool,
        position: u64,
        limit: usize,
        total: bool,
    ) -> Result<Listed, StoreError> {
        self.store
            .query(self.account, filter, ascending, position, limit, total)
    }

    /// The messages with each of these hints, in the order of the hints. A hint that no message has is not in the
    /// result.
    ///
    /// Of a thread with more than `most` messages it gives the newest. The caller gives 1,024 (SCR-061, section 4):
    /// the store takes any number.
    ///
    /// # Errors
    /// [`StoreError::TooLarge`] for more than 256 hints.
    pub fn threads(
        &self,
        hints: &BTreeSet<[u8; 32]>,
        most: NonZeroUsize,
    ) -> Result<Vec<Thread>, StoreError> {
        self.store.threads(self.account, hints, most)
    }

    /// Changes keywords, mailboxes and hints of messages, all in one transaction. A refused entry changes nothing and
    /// does not stop the others. A destroyed message is gone for good; [`EmailSet::destroy`] says what can stay
    /// on the disk, and for how long.
    ///
    /// [`EmailSet`] says what the store checks and what it leaves to the caller.
    ///
    /// `answer` sees what was done before it is committed. With `None` from it nothing is done, and the call gives
    /// `Ok(None)`. It runs while the account is locked, so it must not call the store: that would wait for itself.
    ///
    /// # Errors
    /// [`StoreError::TooLarge`] for too many entries, [`StoreError::TooManyKeys`], [`StoreError::KeywordLength`], and
    /// [`StoreError::StateMismatch`]. After [`StoreError::CommitFailed`] everything may be done or nothing: read the
    /// state again. After any other error nothing is done.
    pub fn set_emails<T>(
        &self,
        set: &EmailSet<'_>,
        answer: impl FnOnce(&SetDone<EmailRefused>) -> Option<T>,
    ) -> Result<Option<T>, StoreError> {
        self.store.set_emails(self.account, set, answer)
    }

    /// Stores the whole of `body` as an upload, charges it and returns its size. `blob` is 16 new random bytes.
    /// `expires` is in whole seconds since 1970; from then on a sweep takes the upload away.
    ///
    /// # Errors
    /// [`StoreError::OverBudget`], [`StoreError::OverQuota`], [`StoreError::NoSpace`], [`StoreError::Reader`],
    /// [`StoreError::BlobExists`], and [`StoreError::NoSuchBlob`] if a sweep took the file first: nothing is stored. After [`StoreError::CommitFailed`] the upload may be there.
    pub fn add_upload(
        &self,
        blob: BlobId,
        body: &mut dyn Read,
        budget: &mut Budget,
        expires: i64,
    ) -> Result<i64, StoreError> {
        self.store
            .add_upload(self.account, blob, body, budget, expires)
    }

    /// Creates and cancels submissions in one transaction. An entry that is refused changes nothing, and the
    /// others are done.
    ///
    /// `answer` gets what was done before it is committed. If it gives `None`, nothing is changed and the result is
    /// `None`. It runs while the account is locked for writing, so it must not call the store.
    ///
    /// # Errors
    /// Nothing is changed, but for [`StoreError::CommitFailed`]: then it is not known.
    pub fn set_submissions<T>(
        &self,
        set: &SubmissionSet<'_>,
        answer: impl FnOnce(&SubmissionSetDone) -> Option<T>,
    ) -> Result<Option<T>, StoreError> {
        self.store.set_submissions(self.account, set, answer)
    }

    /// The submissions with these ids, in this order. One that is not there is left out.
    ///
    /// # Errors
    /// Only those of every call.
    pub fn submissions(&self, ids: &[[u8; 16]]) -> Result<Vec<Submission>, StoreError> {
        self.store.submissions(self.account, ids)
    }

    /// Of the submissions that are not final, the `most` that changed last, by id.
    ///
    /// # Errors
    /// Only those of every call.
    pub fn open_submissions(&self, most: NonZeroUsize) -> Result<Vec<Submission>, StoreError> {
        self.store.open_submissions(self.account, most)
    }

    /// Stores the first keys and the first device of a new account, in one transaction. If exactly these are there
    /// already, it is [`Joined::Done`] too and nothing is written, so a repeat is safe. `at` is when the device was made.
    ///
    /// # Errors
    /// [`StoreError::KeyLength`]: see [`FirstKeys`]. After [`StoreError::CommitFailed`] both are stored or neither:
    /// repeat the call. After any other error nothing is changed.
    pub fn enrol(&self, first: &FirstKeys<'_>, at: SystemTime) -> Result<Joined, StoreError> {
        self.store.enrol(self.account, first, at)
    }

    /// Adds a device by a link or a recovery, and stores the device list that names it, in one transaction.
    ///
    /// If `list` is not the stored one, `check` gets the stored one and says whether it may be replaced. If `list` is
    /// the stored one, `check` is not asked. It runs while the account is locked, so it must not call the store: that
    /// would wait for itself.
    ///
    /// Left to the caller: how many devices an account may have, and whether one is revoked. Both stand in `system.db`.
    ///
    /// # Errors
    /// [`StoreError::KeyLength`] for a list that has not 1 to 16,384 bytes, and [`StoreError::NotEnrolled`]. After
    /// [`StoreError::CommitFailed`] everything is stored or nothing. After any other error nothing is changed.
    pub fn add_device(
        &self,
        device: &NewDevice,
        list: &[u8],
        at: SystemTime,
        check: impl FnOnce(&[u8]) -> bool,
    ) -> Result<Joined, StoreError> {
        self.store.add_device(self.account, device, list, at, check)
    }

    /// # Errors
    /// [`StoreError::NotEnrolled`]
    pub fn keys(&self) -> Result<Keys, StoreError> {
        self.store.keys(self.account)
    }

    /// Replaces the keys that `patch` names, all in one transaction, if `check` allows it.
    ///
    /// `check` gets what is stored now. With `None` from it nothing is changed, and the call gives `Ok(None)`. It runs
    /// while the account is locked, so it must not call the store: that would wait for itself.
    ///
    /// # Errors
    /// [`StoreError::KeyLength`]: see [`KeysPatch`]. [`StoreError::NotEnrolled`]. After [`StoreError::CommitFailed`]
    /// the whole patch is stored or nothing: read the keys again. After any other error nothing is changed.
    pub fn set_keys<T>(
        &self,
        patch: &KeysPatch<'_>,
        check: impl FnOnce(&KeysNow) -> Option<T>,
    ) -> Result<Option<T>, StoreError> {
        self.store.set_keys(self.account, patch, check)
    }

    /// The devices of the account by id, also those that are revoked: only `system.db` knows which.
    ///
    /// It reads every row. What bounds their number is the caller of [`add_device`](Self::add_device).
    ///
    /// # Errors
    /// An id that has not 16 bytes is a failure of the database, and not a shorter list.
    pub fn devices(&self) -> Result<Vec<Device>, StoreError> {
        self.store.devices(self.account)
    }

    /// Gives a device a name of 1 to 1,024 bytes, stored as they are, or takes it away.
    ///
    /// # Errors
    /// [`StoreError::NameLength`] and [`StoreError::NoSuchDevice`]. After [`StoreError::CommitFailed`] the device may
    /// have the new name.
    pub fn rename_device(&self, id: [u8; 16], name_enc: Option<&[u8]>) -> Result<(), StoreError> {
        self.store.rename_device(self.account, id, name_enc)
    }

    /// Changes device names in one account transaction, in id order. The
    /// callback receives one result per patch; its only entry error is
    /// `NoSuchDevice`. Returning `None` rolls back the batch.
    ///
    /// The caller bounds the patch count. The callback must not call the store.
    ///
    /// # Errors
    /// Returns `NameLength` for an invalid name, or a store failure. After
    /// `CommitFailed`, the outcome is uncertain and the names must be read again.
    pub fn rename_devices<T>(
        &self,
        patches: &BTreeMap<[u8; 16], Edit<&[u8]>>,
        answer: impl FnOnce(&[Result<(), StoreError>]) -> Option<T>,
    ) -> Result<Option<T>, StoreError> {
        self.store.rename_devices(self.account, patches, answer)
    }

    /// The labels of the aliases, by id.
    ///
    /// It reads every row. What bounds their number is the caller of [`set_alias_labels`](Self::set_alias_labels).
    ///
    /// # Errors
    /// Only those of every call.
    pub fn alias_labels(&self) -> Result<Vec<AliasLabel>, StoreError> {
        self.store.alias_labels(self.account)
    }

    /// Sets the label of each alias, or takes it away with `None`, all in one transaction. At most 256 labels, each of 1
    /// to 1,024 bytes. Taking away what is not there is no error.
    ///
    /// `before_commit` runs when the labels are written and not yet committed, also if there is none. With `None` from it
    /// nothing is changed, and the call gives `Ok(None)`. It runs while the account is locked, so it must not call the
    /// store: that would wait for itself. Nobody may wait for the store while holding a lock that it needs.
    ///
    /// Left to the caller: that the ids are aliases of this member. The store does not know them.
    ///
    /// # Errors
    /// [`StoreError::TooLarge`] and [`StoreError::LabelLength`]. After [`StoreError::CommitFailed`], which can come after
    /// `before_commit` has succeeded, it is not known whether a label changed. After any other error none has.
    pub fn set_alias_labels<T>(
        &self,
        labels: &BTreeMap<[u8; 32], Option<&[u8]>>,
        before_commit: impl FnOnce() -> Option<T>,
    ) -> Result<Option<T>, StoreError> {
        self.store
            .set_alias_labels(self.account, labels, before_commit)
    }

    /// The push handle of a device, if it has one.
    ///
    /// # Errors
    /// Only those of every call.
    pub fn push_handle(&self, device: [u8; 16]) -> Result<Option<PushHandle>, StoreError> {
        self.store.push_handle(self.account, device)
    }

    /// Writes or replaces the push handle of `device`, and in the same transaction takes away those of all
    /// devices that are not in `standing`. `now` is in whole seconds since 1970.
    ///
    /// Left to the caller, which can see them: which devices stand.
    ///
    /// # Errors
    /// [`StoreError::NoSuchDevice`] if `standing` has not `device`: nothing is written then. After
    /// [`StoreError::CommitFailed`] it is not known whether anything changed.
    pub fn set_push_handle(
        &self,
        device: [u8; 16],
        handle: &PushHandle,
        now: i64,
        standing: &[[u8; 16]],
    ) -> Result<(), StoreError> {
        self.store
            .set_push_handle(self.account, device, handle, now, standing)
    }

    /// Creates and then destroys the calling device's push subscription in one write transaction.
    ///
    /// A create removes the rows of devices outside `standing` and writes the new handle. Its timestamp is
    /// whole seconds since 1970. A destroy removes the device's row even when the row has no usable handle.
    /// `answer` runs before commit while the account is locked. It must not call the store.
    /// If `answer` returns `None`, the writes roll back and the result is `Ok(None)`.
    ///
    /// Left to the caller: which devices stand and which one is calling.
    ///
    /// # Errors
    /// [`StoreError::NoSuchDevice`] for a create if `device` is absent from `standing`.
    /// After [`StoreError::CommitFailed`] it is unknown whether anything changed. After any other error
    /// nothing changed.
    pub fn change_push_handle<T>(
        &self,
        device: [u8; 16],
        create: Option<(&PushHandle, i64)>,
        destroy: bool,
        standing: &[[u8; 16]],
        answer: impl FnOnce(PushChanged) -> Option<T>,
    ) -> Result<Option<T>, StoreError> {
        self.store
            .change_push_handle(self.account, device, create, destroy, standing, answer)
    }

    /// Takes away the push handle of a device. That there is none is no error.
    ///
    /// # Errors
    /// After [`StoreError::CommitFailed`] it is not known whether it is there.
    pub fn delete_push_handle(&self, device: [u8; 16]) -> Result<(), StoreError> {
        self.store.delete_push_handle(self.account, device)
    }
}

/// The result of a push subscription change, provided to the caller before commit.
pub struct PushChanged {
    /// True when a destroy removes a usable handle, including one created in the same call.
    pub destroyed: bool,
}

/// *Insert a delivery* from the edge.
///
/// ```compile_fail,E0451
/// use std::sync::Arc;
/// use inkfold_store::{AccountStore, InsertDelivery};
/// type Random = Box<dyn Fn() -> Option<[u8; 16]> + Send + Sync>;
/// fn insert(store: Arc<AccountStore>, random: Random) -> InsertDelivery {
///     InsertDelivery { store, random }
/// }
/// ```
pub struct InsertDelivery {
    store: Arc<AccountStore>,
    random: Box<dyn Fn() -> Option<[u8; 16]> + Send + Sync>,
}

impl InsertDelivery {
    /// `random` gives 16 random bytes for the name of a blob, or `None` if it has none.
    #[must_use]
    pub fn made_by_vault_core(
        store: Arc<AccountStore>,
        random: impl Fn() -> Option<[u8; 16]> + Send + Sync + 'static,
    ) -> Self {
        Self {
            store,
            random: Box::new(random),
        }
    }

    /// Stores a delivery once.
    #[must_use]
    pub fn insert(&self, a: AccountUuid, delivery: Delivery<'_>) -> Inserted {
        self.store.insert(a, delivery, &self.random)
    }
}

/// *Create*: the database of a new account.
///
/// ```compile_fail,E0451
/// use std::sync::Arc;
/// use inkfold_store::{AccountStore, CreateAccount};
/// fn create(store: Arc<AccountStore>) -> CreateAccount { CreateAccount { store } }
/// ```
pub struct CreateAccount {
    store: Arc<AccountStore>,
}

impl CreateAccount {
    #[must_use]
    pub fn made_by_vault_core(store: Arc<AccountStore>) -> Self {
        Self { store }
    }

    /// `limit` is the quota in bytes. A negative one is a failure. The account's directory must be there.
    #[must_use]
    pub fn create(&self, a: AccountUuid, limit: i64) -> Created {
        self.store.create(a, limit)
    }
}

/// *Sweep*: deletes what deliveries and uploads that did not end have left, takes away the uploads that have
/// expired, and checks the charge and the files of the account.
///
/// ```compile_fail,E0451
/// use std::sync::Arc;
/// use inkfold_store::{AccountStore, SweepAccount};
/// fn sweep(store: Arc<AccountStore>) -> SweepAccount { SweepAccount { store } }
/// ```
pub struct SweepAccount {
    store: Arc<AccountStore>,
}

impl SweepAccount {
    #[must_use]
    pub fn made_by_vault_core(store: Arc<AccountStore>) -> Self {
        Self { store }
    }

    /// Deletes only files that are at least 1 hour old at `now`, and takes away the uploads that have expired at
    /// `now`, with their charge.
    ///
    /// `now` must be the real clock: a later one takes uploads that are not sent yet too early.
    #[must_use]
    pub fn sweep(&self, a: AccountUuid, now: SystemTime) -> Sweeping {
        self.store.sweep(a, now)
    }
}

/// *Set the limit*: gives one account another quota.
///
/// ```compile_fail,E0451
/// use std::sync::Arc;
/// use inkfold_store::{AccountStore, SetQuotaLimit};
/// fn limit(store: Arc<AccountStore>) -> SetQuotaLimit { SetQuotaLimit { store } }
/// ```
pub struct SetQuotaLimit {
    store: Arc<AccountStore>,
}

impl SetQuotaLimit {
    #[must_use]
    pub fn made_by_vault_core(store: Arc<AccountStore>) -> Self {
        Self { store }
    }

    /// `limit` is in bytes. A negative one is a failure.
    #[must_use]
    pub fn set(&self, a: AccountUuid, limit: i64) -> LimitSet {
        self.store.set_limit(a, limit)
    }
}

/// *Due*, *begin*, *read* and *settle* (SCR-005, C2): the queue of outgoing mail, also for a member who is logged
/// out. They reach the table `submission`, read its files and give back the charge for them, and nothing else: no
/// stored mail, and no file is deleted. The errors are codes, with no id and no row.
///
/// ```compile_fail,E0451
/// use std::sync::Arc;
/// use inkfold_store::{AccountStore, OutboundQueue};
/// fn queue(store: Arc<AccountStore>) -> OutboundQueue { OutboundQueue { store } }
/// ```
///
/// It reaches no mail and gives no account. Each name is a method of an [`AccountHandle`] or, for `account`, of an
/// `Arc<AccountStore>`, and there it compiles:
///
/// ```
/// use std::sync::Arc;
/// use inkfold_store::{AccountHandle, AccountStore, AccountUuid, AuthContext, BlobId, MessageStore};
/// fn mail(handle: &AccountHandle) {
///     let _ = handle.message(1);
///     let _ = handle.body(1);
///     let _ = handle.blob(BlobId([0; 16]));
/// }
/// fn account(store: &Arc<AccountStore>, a: AccountUuid, auth: &AuthContext) {
///     let _ = store.account(a, auth);
/// }
/// ```
///
/// ```compile_fail,E0599
/// use inkfold_store::OutboundQueue;
/// fn mail(queue: &OutboundQueue) { let _ = queue.message(1); }
/// ```
///
/// ```compile_fail,E0599
/// use inkfold_store::OutboundQueue;
/// fn mail(queue: &OutboundQueue) { let _ = queue.body(1); }
/// ```
///
/// ```compile_fail,E0599
/// use inkfold_store::{BlobId, OutboundQueue};
/// fn mail(queue: &OutboundQueue) { let _ = queue.blob(BlobId([0; 16])); }
/// ```
///
/// ```compile_fail,E0599
/// use inkfold_store::{AccountUuid, AuthContext, OutboundQueue};
/// fn account(queue: &OutboundQueue, a: AccountUuid, auth: &AuthContext) {
///     let _ = queue.account(a, auth);
/// }
/// ```
pub struct OutboundQueue {
    store: Arc<AccountStore>,
}

impl OutboundQueue {
    #[must_use]
    pub fn made_by_vault_core(store: Arc<AccountStore>) -> Self {
        Self { store }
    }

    /// The rows of this account that are `held`, `queued` or `sending`, by id.
    ///
    /// # Errors
    /// Only those of every call.
    pub fn due(&self, a: AccountUuid) -> Result<Vec<OutboundRow>, StoreError> {
        self.store.outbound_due(a)
    }

    /// Makes of a `held` or `queued` row what `step` names. `false`: nothing was written.
    ///
    /// # Errors
    /// After [`StoreError::CommitFailed`] the step may be done or not. After any other error nothing is done.
    pub fn begin(
        &self,
        a: AccountUuid,
        id: [u8; 16],
        step: Begin,
        now: SystemTime,
    ) -> Result<bool, StoreError> {
        self.store.outbound_begin(a, id, step, now)
    }

    /// The sealed bytes of a row that is `sending` and has its blob. [`OutboundRow::size`] is their length.
    ///
    /// # Errors
    /// [`StoreError::NoSuchBlob`] for any other row and for an id that the account has not. [`StoreError::Disk`]
    /// with `NotFound` if the file is lost, and with `InvalidData` if its length is not the row's.
    pub fn read(&self, a: AccountUuid, id: [u8; 16]) -> Result<Box<dyn Read + Send>, StoreError> {
        self.store.outbound_read(a, id)
    }

    /// Writes down what the edge said. `decide` gets the row, or `None` if this account has no such id, inside the
    /// write transaction. `None` from it, or a [`Settle`] that the row's state does not allow: `false`, and nothing
    /// is written. `decide` runs while the account is locked, so it must not call the store.
    ///
    /// # Errors
    /// After [`StoreError::CommitFailed`] it may be written or not. After any other error nothing is written.
    pub fn settle(
        &self,
        a: AccountUuid,
        id: [u8; 16],
        now: SystemTime,
        decide: impl FnOnce(Option<&OutboundRow>) -> Option<Settle>,
    ) -> Result<bool, StoreError> {
        self.store.outbound_settle(a, id, now, decide)
    }
}
