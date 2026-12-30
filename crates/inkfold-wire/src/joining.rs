//! What an app and the vault exchange to join: the texts of the two QR codes, the bodies of `/enrol/*`, `/link/*`
//! and `/recovery/*`, and `Invite/set` (SCR-070, SCR-071). `/enrol/activate`, `/link/collect` and `/recovery/wrap`
//! are asked with an [`Empty`](crate::Empty) object. No signature is checked here.
//!
//! No type has a `Debug`: each holds a key, a wrap or an id of a member (INV-7).

mod enrol;
mod invite;
mod link;
mod recovery;
mod texts;

#[cfg(test)]
mod tests;

pub use enrol::{EnrolAccount, EnrolmentBinding, RegistrationStart, RegistrationStartAnswer};
pub use invite::{InviteCreate, InviteCreated, InviteSet, InviteSetAnswer};
pub use link::{
    Handover, LinkApprove, LinkApproved, LinkCollected, LinkCreate, LinkCreateAnswer, LinkDevice,
    LinkPending, LinkPendingAnswer, LinkReveal,
};
pub use recovery::{RecoveryDevice, RecoveryHashes, RecoveryWrapAnswer};
pub use texts::{Host, InviteText, LinkText};
