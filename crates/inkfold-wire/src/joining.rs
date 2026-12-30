//! What an app and the vault exchange to join: the texts of the two QR codes, the bodies of `/enrol/*`, `/link/*`
//! and `/recovery/*`, and `Invite/set` (SCR-070, SCR-071). `/enrol/activate`, `/link/collect` and `/recovery/wrap`
//! are asked with an [`Empty`](crate::Empty) object. No signature is checked here.
//!
//! The forms that those two leave open are those of SCR-101.
//!
//! No type has a `Debug`: each holds a key, a wrap or an id of a member (INV-7).

use crate::Budget;

mod enrol;
mod invite;
mod link;
mod recovery;
mod texts;

pub use enrol::{EnrolAccount, EnrolmentBinding, RegistrationStart, RegistrationStartAnswer};
pub use invite::{InviteCreate, InviteCreated, InviteSet, InviteSetAnswer};
pub use link::{
    Handover, LinkApprove, LinkApproved, LinkCollected, LinkCreate, LinkCreateAnswer, LinkDevice,
    LinkPending, LinkPendingAnswer, LinkReveal,
};
pub use recovery::{RecoveryDevice, RecoveryHashes, RecoveryWrapAnswer};
pub use texts::{Host, InviteText, LinkText};

/// More than any shape here has: 22 items in a [`RecoveryDevice`] and two levels. The rest is room, so that a body with
/// a member twice or one too many gets the answer for that and not the one for a body that is too large.
const SHAPE: Budget = Budget {
    bytes: 0,
    items: 64,
    depth: 4,
};

/// The body of `/enrol/password/start`, `/enrol/activate`, `/link/device`, `/link/collect`, `/recovery/wrap` and
/// `/recovery/password/start` (SCR-070, decision 6; SCR-101, point 9).
pub const SMALL_BODY: Budget = Budget {
    bytes: 4_096,
    ..SHAPE
};

/// The body of `/enrol/account` (SCR-070, decision 6).
pub const ENROL_ACCOUNT_BODY: Budget = Budget {
    bytes: 98_304,
    ..SHAPE
};

/// The body of `/link/create`, `/link/pending` and `/link/reveal`. The bytes are the `maxSizeRequest` of the
/// [`Session`](crate::Session) (SCR-101, point 9).
pub const LINK_BODY: Budget = Budget {
    bytes: 1_048_576,
    ..SHAPE
};

/// The body of `/link/approve` (SCR-071, decision 5).
pub const LINK_APPROVE_BODY: Budget = Budget {
    bytes: 16_384,
    ..SHAPE
};

/// The body of `/recovery/device` (SCR-071, decision 6).
pub const RECOVERY_DEVICE_BODY: Budget = Budget {
    bytes: 32_768,
    ..SHAPE
};

/// The most that a client takes as the answer of `/recovery/wrap` (SCR-101, point 9).
pub const RECOVERY_WRAP_ANSWER: Budget = Budget {
    bytes: 131_072,
    ..SHAPE
};

#[cfg(test)]
mod tests;
