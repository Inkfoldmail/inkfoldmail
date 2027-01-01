#![forbid(unsafe_code)]
#![cfg_attr(not(feature = "tls"), no_std)]
//! The Edge to Vault Protocol (`no_std`, spec B4). So far the rules for when to send (card
//! T15a), the header and nineteen of the frames (cards T15c, T15d3, T15d4, T15h and T15j), the order of the frames of a
//! record (card T15d3), the first frames with the version and the times (card T15d4), and the bounded readers of
//! the vault's frames (card T15d1) and of the edge's (card T17b1). Also the frames between `edge-smtpd`
//! and `edge-keyd`, those between `edge-smtpd` and `edge-spool` with their order (card T15e), and those between
//! `edge-spool` and `edge-keyd` for the link's signature (card T15b3), which have the same header. And those between `vault-core` and `vault-auth` (card T22d2), and those by which
//! `edge-smtpd` stages a received message in `edge-spool`, with their order (card T15l1).
//!
//! With the feature `tls`, which needs `std`: the pins of both sides of the link (card T15b1).

extern crate alloc;

mod arriving;
mod auth;
mod frame;
mod handover;
mod incoming;
mod ipc;
mod out;
#[cfg(feature = "tls")]
mod pinned;
mod record;
mod sending;
mod staging;
mod start;

pub use arriving::Arriving;
pub use auth::{
    Access, AccessQuestion, AddDevice, AuthRefusal, AuthToCore, CoreToAuth, Device, Enrol,
    LoginFinish, LoginStart, Pair, PasswordFinish, PasswordStart, Recover, Recovery,
    RefreshQuestion, RegisterStart, Wait,
};
pub use frame::{
    Ack, AuditHead, Budget, Deliver, DeliverPiece, DeviceList, Directory, EdgeToVault, FrameError,
    Hello, KeyBundle, LARGEST_DIRECTORY, LARGEST_FRAME, Nack, SubmissionKey, Uuid, VaultToEdge,
    Welcome,
};
pub use handover::{
    CONNECTION_BUDGET, EdgeSig, LARGEST_MESSAGE, LARGEST_PIECE, LARGEST_PKESK_AND_ENVELOPE,
    LARGEST_RECORD, MOST_RECORDS, Order, Piece, Record, SessionToSpool, SpoolRefusal,
    SpoolToSession, Verdict,
};
pub use incoming::Incoming;
pub use ipc::{
    DkimSignatures, KeydToOut, KeydToSession, KeydToSpool, LinkSignature, OutToKeyd, Refusal,
    SealSignature, SessionToKeyd, SignDkim, SignLink, SignSeal, SignTls, SpoolToKeyd, TlsSignature,
};
pub use out::{LARGEST_SUBMISSION, OutCode, OutDone, OutStatus, OutStore, Submit, SubmitPiece};
#[cfg(feature = "tls")]
pub use pinned::{Pin, PinRefused, edge_side, vault_side};
pub use record::{Counted, Records};
pub use sending::{Answer, Backoff, IN_FLIGHT, Key, Offer, Window};
pub use staging::{
    LARGEST_STAGED, MOST_READ_BACKS, STAGING_BUDGET, SpoolToStaging, Stage, Staged, StagingOrder,
    StagingRefusal, StagingToSpool, begins_staging,
};
pub use start::{
    FRAME, First, HANDSHAKE, KEYD_READ, KEYD_WRITE, PING_EVERY, PROTO, SIGN_LINK_WAIT, SILENT,
    welcome_for,
};
