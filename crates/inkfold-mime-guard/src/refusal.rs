use std::{error::Error, fmt};

/// Why a message was refused. It names the limit and never holds message data (INV-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Refusal {
    /// The message is longer than [`crate::Limits::message_bytes`].
    MessageTooLong,
    /// A line in a header block is longer than [`crate::Limits::header_line_bytes`].
    HeaderLineTooLong,
    /// A header block has more than [`crate::Limits::header_fields`] fields.
    TooManyHeaderFields,
    /// A header block is longer than the limits on lines and fields allow together, which takes
    /// folded fields; or the header blocks of all parts together hold more fields or values than they
    /// allow.
    HeadersTooLarge,
    /// The parser library could take more than [`crate::Limits::decoding_bytes`] to decode the fields that
    /// describe content.
    DecodingTooLarge,
    /// The message has neither a header field nor an empty line, so it is not a message.
    HeaderBlockMissing,
    /// Parts are nested deeper than [`crate::Limits::depth`].
    TooDeep,
    /// The message has more than [`crate::Limits::parts`] parts.
    TooManyParts,
    /// The boundary of a multipart shares a delimiter line with that of one around it: they are equal, or
    /// one continues the other with a blank or `--`. Such a line could belong to either of them.
    BoundaryReused,
    /// A content type or a file name is longer than [`crate::Limits::name_bytes`].
    NameTooLong,
    /// The parser library gave no structure, or one in which a part is reached twice or not at all.
    StructureUnreadable,
    /// The caller's [`crate::Budget`] ran out.
    BudgetSpent(Resource),
}

/// One counter of a [`crate::Budget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resource {
    /// Bytes held.
    Bytes,
    /// Items held.
    Items,
    /// Levels of nesting.
    Depth,
    /// Steps of work.
    Steps,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MessageTooLong => "the message is too long",
            Self::HeaderLineTooLong => "a header line is too long",
            Self::TooManyHeaderFields => "a header block has too many fields",
            Self::HeadersTooLarge => "the header blocks are too large",
            Self::DecodingTooLarge => "the content fields take too much memory to decode",
            Self::HeaderBlockMissing => "the message has no header block",
            Self::TooDeep => "the parts are nested too deep",
            Self::TooManyParts => "the message has too many parts",
            Self::BoundaryReused => "a multipart shares a delimiter line with one around it",
            Self::NameTooLong => "a content type or a file name is too long",
            Self::StructureUnreadable => "the structure cannot be read",
            Self::BudgetSpent(Resource::Bytes) => "the budget for bytes ran out",
            Self::BudgetSpent(Resource::Items) => "the budget for items ran out",
            Self::BudgetSpent(Resource::Depth) => "the budget for depth ran out",
            Self::BudgetSpent(Resource::Steps) => "the budget for steps ran out",
        })
    }
}

impl Error for Refusal {}
