//! The MIME guard over one slice (spec B5.1, card T12b2). Pure: nothing is logged and no reply is chosen.

use inkfold_mime_guard::{Budget, Limits, Refusal, Structure, check};

/// A refusal of the guard, by whose fault it is. The reply for each is open (OP-8, card T12c4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The message broke a limit or cannot be read.
    Message(Refusal),
    /// The edge could not finish the check. The message is not blamed, and it is not accepted either.
    Ours(Refusal),
}

/// Checks the structure of `message`, which is everything the client sent, headers first.
///
/// The answers that mean "not checked" stay as the guard gives them: `Structure::damaged`,
/// `Leaf::EncodedMessage`, `Leaf::UnopenedMultipart` and `FileName::Undetermined`.
///
/// # Errors
///
/// The first limit that the message breaks, sorted. It holds no message data (INV-7).
pub fn guard(message: &[u8], limits: &Limits, budget: &mut Budget) -> Result<Structure, Refused> {
    let limits = Limits {
        message_bytes: message.len().min(limits.message_bytes),
        ..*limits
    };
    check(message, &limits, budget).map_err(sorted)
}

/// Whose fault `refusal` is. Every variant known today is named. `Refusal` is `non_exhaustive`, so a new one
/// compiles here and counts as ours until it is sorted.
#[expect(
    clippy::match_same_arms,
    reason = "every known variant is named (card T12b2, ruling 1)"
)]
fn sorted(refusal: Refusal) -> Refused {
    match refusal {
        Refusal::MessageTooLong
        | Refusal::HeaderLineTooLong
        | Refusal::TooManyHeaderFields
        | Refusal::HeadersTooLarge
        | Refusal::DecodingTooLarge
        | Refusal::HeaderBlockMissing
        | Refusal::TooDeep
        | Refusal::TooManyParts
        | Refusal::BoundaryReused
        | Refusal::NameTooLong
        | Refusal::StructureUnreadable => Refused::Message(refusal),
        Refusal::BudgetSpent(_) => Refused::Ours(refusal),
        _ => Refused::Ours(refusal),
    }
}

#[cfg(test)]
mod tests;
