#![forbid(unsafe_code)]
//! Account database schema, blobs, commit, shredding (spec B4). So far mail from the edge (cards T16a and T16b), the
//! mailboxes and the mail of a user (cards T16c1 and T16c2), what a user uploads and sends (card T16c5), and the keys, devices and alias labels (card
//! T16c4).
//!
//! A user reaches the own account through [`MessageStore::account`]. Beside it there are the calls without a
//! user that the CEO allowed: the four of SCR-038, decision 6, which return outcome codes and counts only, but that
//! *insert a delivery* also gives the push handles of the account to which it has stored a new message in the
//! Inbox (SCR-077)
//! ([`InsertDelivery`], [`CreateAccount`], [`SweepAccount`] and [`SetQuotaLimit`]), and the four of SCR-005 and
//! SCR-096 on the queue of outgoing mail ([`OutboundQueue`]). There is no other way to an account (INV-11).

mod blobs;
mod budget;
mod database;
mod disk;
mod doors;
mod error;
mod names;

pub use budget::Budget;
pub use database::{
    AccountStore, AliasLabel, Begin, Change, Changes, Created, Databases, Delivery, Device, Edit,
    Email, EmailPatch, EmailRefused, EmailSet, Emails, Filter, FirstKeys, Inserted, ItemType,
    Joined, Keys, KeysNow, KeysPatch, LARGEST_PKESK_AND_ENVELOPE, Lease, LeaseError, LimitSet,
    Listed, Mailbox, MailboxPatch, MailboxRefused, MailboxSet, Mailboxes, Message, NewDevice,
    NewMailbox, NewSubmission, OutboundRow, OutboundState, PushHandle, PushHandles, PushSink, Role,
    SetDone, Settle, Submission, SubmissionRefused, SubmissionSet, SubmissionSetDone, Sweeping,
    Thread, Usage,
};
pub use doors::{
    AccountHandle, AuthContext, CreateAccount, InsertDelivery, MessageStore, OutboundQueue,
    PushChanged, SetQuotaLimit, SweepAccount,
};
pub use error::StoreError;
pub use names::{AccountUuid, BlobId, database_path};
