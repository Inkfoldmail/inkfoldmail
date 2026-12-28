#![forbid(unsafe_code)]
//! The structural check that every received message passes before any other code looks inside it
//! (spec B4, B5.1). It answers one question, "is the structure of this message within our limits?",
//! and says nothing about the content.
//!
//! [`check`] works in four steps:
//!
//! 1. It scans the top-level header block for line ends and applies the limits on it.
//! 2. It estimates the memory that `mail-parser` would take to decode the fields that describe content,
//!    refuses the message above a limit, and reserves the estimate.
//! 3. It hands the message to `mail-parser`, whose own limits are set from ours. That library cuts a
//!    message off at a limit and carries on, so its flags are read afterwards and refused.
//! 4. It walks the parts, each of them once, and applies the limits to every one.
//!
//! The interface is provisional until the session card (T12) is written out.

mod budget;
mod decoding;
mod headers;
mod outline;
mod refusal;
mod structure;

pub use budget::{Amounts, Budget};
pub use refusal::{Refusal, Resource};
pub use structure::{FileName, Leaf, Part, Structure};

/// What a message may hold. [`Limits::default`] gives the numbers of spec B5.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Bytes in the whole message.
    pub message_bytes: usize,
    /// Bytes in one line of a header block, without its line ending.
    pub header_line_bytes: usize,
    /// Header fields in one header block. A field that is folded over several lines counts once.
    pub header_fields: usize,
    /// How many containers may enclose a part. A multipart is a container, and so is a
    /// `message/rfc822` part. The message itself is not, so a plain message has depth 0.
    pub depth: usize,
    /// Parts in the whole message, containers and the root part included.
    pub parts: usize,
    /// Bytes in the content type or in the file name of one part. B5.1 has no number for this.
    pub name_bytes: usize,
    /// Bytes of memory that the parser library may take to decode the `Content-Type`,
    /// `Content-Disposition` and `Content-Transfer-Encoding` fields of the whole message, by the guard's
    /// estimate. **The default is proposed and awaits the CEO; it is a number to set** (SCR-014).
    pub decoding_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            message_bytes: 52_428_800,
            header_line_bytes: 4_096,
            header_fields: 1_000,
            depth: 10,
            parts: 500,
            name_bytes: 1_024,
            // Proposed, awaits the CEO; a number to set (SCR-014).
            decoding_bytes: 64_000_000,
        }
    }
}

impl Limits {
    /// The size of a header block that has the most fields, each on one line of the greatest length.
    /// Folding could otherwise make a block of one field as long as the message.
    fn header_block_bytes(&self) -> usize {
        self.header_fields
            .saturating_mul(self.header_line_bytes.saturating_add(2))
    }

    /// Header fields in the whole message, every part at its limit.
    fn all_header_fields(&self) -> usize {
        self.header_fields.saturating_mul(self.parts)
    }
}

/// Checks the structure of `message`, which is everything the sender transmitted, headers first.
///
/// # For whoever reads the message next
///
/// The limits hold only for a reader that parses with the guard's settings of `mail-parser`. With other
/// settings, its defaults included, the library can find thousands of parts and any depth in a message
/// that passed here, because it drops header fields at other places. So every later reader either goes
/// through this crate or passes its own result through the same checks.
///
/// A message may consist of headers only, without the empty line after them.
///
/// What the guard itself takes is counted. **What the library takes is an estimate** from reading its
/// source, reserved before it runs: nothing stops the library from taking more. The bound on memory
/// rests on that estimate and on [`Limits::decoding_bytes`].
///
/// The work and the memory are charged to `budget`, whose [`Budget::used`] is valid after a refusal
/// too. [`Budget::for_limits`] is enough for every message that is within `limits`.
///
/// # Errors
///
/// The first limit that the message breaks. No [`Refusal`] carries message data.
pub fn check(message: &[u8], limits: &Limits, budget: &mut Budget) -> Result<Structure, Refusal> {
    if message.len() > limits.message_bytes {
        return Err(Refusal::MessageTooLong);
    }
    headers::check_block(message, limits, budget)?;
    let decoding = decoding::decoding_bytes(message, limits, budget)?;
    structure::read(message, decoding, limits, budget)
}
