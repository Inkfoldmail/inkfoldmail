//! What the caller knows about a message. The crate finds out nothing by itself: it asks no block list,
//! checks no signature, parses no message and opens no file.

use std::fmt;

/// Everything the rules look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts<'a> {
    /// One answer for each block list the caller asked. Its place here is its number in
    /// [`crate::Reason::BlockListed`]. No list asked means an empty slice.
    pub block_lists: &'a [BlockList],
    pub spf: Spf,
    /// One result for each signature. Empty for a message that has none, and then no DKIM rule fires.
    pub dkim: &'a [Dkim],
    /// Adds no points, whatever it is: an ARC result overrides nothing.
    pub arc: Arc,
    pub dmarc: Dmarc,
    /// `None` means not known, for example because the header block was not read whole. It is not a 0.
    pub headers: Option<HeaderCounts>,
    /// Another reader may divide the message into other parts: `Structure::damaged` of the MIME guard.
    pub damaged: bool,
    /// The parts that hold no other part.
    pub leaves: &'a [Leaf<'a>],
}

/// What one block list said about the sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockList {
    Listed,
    NotListed,
    NoAnswer,
}

/// The SPF result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spf {
    None,
    Neutral,
    Pass,
    Fail,
    SoftFail,
    TempError,
    PermError,
    /// The check ran into a limit of its own.
    Stopped,
}

/// The result of one DKIM signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dkim {
    Pass,
    Fail,
    Neutral,
    TempError,
    PermError,
    /// The check ran into a limit of its own.
    Stopped,
}

/// The result of the whole ARC chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arc {
    /// The message has no ARC field.
    None,
    Pass,
    Fail,
    /// The check ran into a limit of its own.
    Stopped,
}

/// The DMARC result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dmarc {
    /// The `From` domain has no policy record.
    None,
    Pass,
    /// With the policy in effect.
    Fail(Policy),
    TempError,
    PermError,
    /// Not exactly one `From` field with exactly one address.
    RefusedFrom,
    /// The check ran into a limit of its own.
    Stopped,
}

/// What the `From` domain asks for when DMARC fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    None,
    Quarantine,
    Reject,
    NotKnown,
}

/// How many fields of each name stand in the top-level header block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderCounts {
    pub date: usize,
    pub from: usize,
    pub message_id: usize,
    pub subject: usize,
}

/// A part that holds no other part.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Leaf<'a> {
    /// The content type, if the part declares one. The bytes are the sender's. No rule reads them yet.
    pub content_type: Option<&'a [u8]>,
    pub name: FileName<'a>,
    pub content: Content,
}

/// Shows no message data (INV-7).
impl fmt::Debug for Leaf<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Leaf")
            .field("name", &self.name)
            .field("content", &self.content)
            .finish_non_exhaustive()
    }
}

/// The file name of a part.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FileName<'a> {
    Absent,
    /// Nobody can tell whether there is a name, or whether it is whole.
    Undetermined,
    /// The name, decoded. The bytes are the sender's.
    Named(&'a [u8]),
}

/// Shows no message data (INV-7).
impl fmt::Debug for FileName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Absent => "Absent",
            Self::Undetermined => "Undetermined",
            Self::Named(_) => "Named(..)",
        })
    }
}

/// Whether the inside of a part is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content {
    Opened(Macros),
    /// A message inside the message that is encoded, and was left closed.
    EncodedMessage,
    /// A part that calls itself a multipart, and could not be opened.
    UnopenedMultipart,
}

/// Whether a part holds an Office document with macros.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Macros {
    Found,
    NotFound,
    NotChecked,
}
