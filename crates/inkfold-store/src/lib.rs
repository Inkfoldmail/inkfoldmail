#![forbid(unsafe_code)]
//! Account database schema, blobs, commit, shredding (spec B4). So far mail from the edge (cards T16a and T16b), the
//! mailboxes and the mail of a user (cards T16c1 and T16c2), and what a user uploads and sends (card T16c5).
//!
//! A user reaches the own account through [`MessageStore::account`]. Beside it there are the four calls without
//! a user of SCR-038, decision 6, which return outcome codes and counts only: [`InsertDelivery`],
//! [`CreateAccount`], [`SweepAccount`] and [`SetQuotaLimit`]. There is no other way to an account (INV-11).

mod blobs;
mod budget;
mod database;
mod disk;
mod doors;
mod error;
mod names;

pub use budget::Budget;
pub use database::{
    AccountStore, Change, Changes, Created, Databases, Delivery, Edit, Email, EmailPatch,
    EmailRefused, EmailSet, Emails, Filter, Inserted, ItemType, Lease, LeaseError, LimitSet,
    Listed, Mailbox, MailboxPatch, MailboxRefused, MailboxSet, Mailboxes, Message, NewMailbox,
    NewSubmission, Role, SetDone, Submission, SubmissionRefused, SubmissionSet, SubmissionSetDone,
    Sweeping, Thread, Usage,
};
pub use doors::{
    AccountHandle, AuthContext, CreateAccount, InsertDelivery, MessageStore, SetQuotaLimit,
    SweepAccount,
};
pub use error::StoreError;
pub use names::{AccountUuid, BlobId, database_path};
