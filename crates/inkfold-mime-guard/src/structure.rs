use std::fmt;

use mail_parser::{Encoding, HeaderForm, MessageParser, MessagePart, PartFlags, PartKind};

use crate::{
    Budget, Limits, Refusal,
    budget::{count, library_bytes},
    headers,
    outline::{Place, outline},
};

/// What a message within the limits is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Structure {
    /// Parts in the whole message, containers and the root part included.
    pub parts: usize,
    /// The greatest number of containers around a part; see [`Limits::depth`].
    pub depth: usize,
    /// The parts that hold no other part, in the order of the message.
    pub leaves: Vec<Leaf>,
}

/// A part that holds no other part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Leaf {
    /// Content of any type.
    Content(Part),
    /// A message inside the message that is in a transfer encoding, such as base64 or
    /// quoted-printable, and that the guard did not open. **Nothing inside it has been checked.** Whoever decodes it must pass the decoded
    /// bytes through [`crate::check`] before parsing them (SCR-012).
    EncodedMessage(Part),
}

/// The description of one part.
///
/// The content type and the file name come from the sender. They are untrusted bytes, and neither has
/// been judged: a file name may hold path separators, control characters or a misleading extension.
#[derive(Clone, PartialEq, Eq)]
pub struct Part {
    /// The content type, as `type/subtype` in lower case, if the part declares one.
    pub content_type: Option<Vec<u8>>,
    /// The file name, if the part has one. The library has decoded it, and has put U+FFFD in place of
    /// bytes that are not valid text.
    pub file_name: Option<Vec<u8>>,
    /// The length of the body as received, before any transfer encoding is removed.
    pub bytes: usize,
}

/// Shows no message data (INV-7).
impl fmt::Debug for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Part")
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

/// The header fields that `mail-parser` would otherwise take apart. The guard needs none of them, so
/// they stay unread: less code runs on hostile input, and less memory is taken for it.
const UNREAD_FIELDS: [&str; 31] = [
    "Bcc",
    "Cc",
    "Comments",
    "Content-Description",
    "Content-ID",
    "Content-Language",
    "Content-Location",
    "Date",
    "From",
    "In-Reply-To",
    "Keywords",
    "List-Archive",
    "List-Help",
    "List-ID",
    "List-Owner",
    "List-Post",
    "List-Subscribe",
    "List-Unsubscribe",
    "Message-ID",
    "Received",
    "References",
    "Reply-To",
    "Resent-Bcc",
    "Resent-Cc",
    "Resent-Date",
    "Resent-From",
    "Resent-Message-ID",
    "Resent-Sender",
    "Resent-To",
    "Return-Path",
    "Sender",
];

/// Parses `message` and applies the limits to every part.
pub(crate) fn read(
    message: &[u8],
    limits: &Limits,
    budget: &mut Budget,
) -> Result<Structure, Refusal> {
    budget.work(message.len())?;
    budget.hold_bytes(library_bytes(message.len(), limits))?;
    let parsed = parser(limits)
        .parse(message)
        .ok_or(Refusal::StructureUnreadable)?;
    let table: Vec<MessagePart<'_>> = parsed.parts().collect();
    let places = outline(
        table.len(),
        |id, inside| {
            if let Some(part) = table.get(id) {
                inside.extend(part.nested().map(|nested| index(&nested.root_part())));
                inside.extend(part.children().map(|child| index(&child)));
            }
        },
        limits,
        budget,
    )?;

    let mut found = Structure {
        parts: places.len(),
        depth: 0,
        leaves: Vec::with_capacity(places.len()),
    };
    for place in &places {
        let part = table.get(place.id).ok_or(Refusal::StructureUnreadable)?;
        headers::check_block(part.raw_headers(), limits, budget)?;
        refuse_what_was_cut_off(part, place, limits)?;
        refuse_a_reused_boundary(part, place, &places, &table, budget)?;
        found.depth = found.depth.max(place.depth);
        if part.nested().is_none() && part.children().len() == 0 {
            found.leaves.push(leaf(part, limits, budget)?);
        }
    }
    Ok(found)
}

/// The library with each of its limits set from ours. Its units differ in three places: its depth
/// counts the message itself, its limit on fields is for the whole message, and its limit on a header
/// block is in bytes.
fn parser(limits: &Limits) -> MessageParser {
    let parser = MessageParser::new()
        .max_depth(limits.depth.saturating_add(1))
        .max_parts(limits.parts)
        .max_encoded_nesting(0)
        .max_headers(limits.all_header_fields())
        .max_header_values(limits.all_header_fields())
        .max_header_size(limits.header_block_bytes());
    UNREAD_FIELDS
        .into_iter()
        .fold(parser, |parser, name| parser.header(name, HeaderForm::Raw))
}

/// At a limit, the library sets a flag on the part, leaves out the rest and carries on. What it left
/// out has not been checked, so every such flag is a refusal.
fn refuse_what_was_cut_off(
    part: &MessagePart<'_>,
    place: &Place,
    limits: &Limits,
) -> Result<(), Refusal> {
    let flags = part.flags();
    if flags.contains(PartFlags::HEADER_LIMIT) {
        return Err(Refusal::HeadersTooLarge);
    }
    if flags.contains(PartFlags::LIMIT_REACHED) {
        // One flag serves two limits. The one on depth sets it on a container that stands at the
        // greatest depth and stays closed; anywhere else it is the one on parts.
        let closed_container = place.depth == limits.depth
            && part
                .content_type()
                .map_or(matches!(part.kind(), PartKind::Binary), |kind| {
                    matches!(kind.ctype(), "multipart" | "message")
                });
        return Err(if closed_container {
            Refusal::TooDeep
        } else {
            Refusal::TooManyParts
        });
    }
    Ok(())
}

/// Compares the boundary that `part` declares with those of the multiparts around it. A part that the
/// library could not open as a multipart counts too, because another reader may open it.
fn refuse_a_reused_boundary(
    part: &MessagePart<'_>,
    place: &Place,
    places: &[Place],
    table: &[MessagePart<'_>],
    budget: &mut Budget,
) -> Result<(), Refusal> {
    let Some(boundary) = part
        .content_type()
        .filter(|kind| kind.ctype() == "multipart")
        .and_then(|kind| kind.attribute("boundary"))
    else {
        return Ok(());
    };
    let mut container = place.container;
    while let Some(place) = container.and_then(|at| places.get(at)) {
        budget.work(boundary.len())?;
        if table.get(place.id).and_then(MessagePart::boundary) == Some(boundary) {
            return Err(Refusal::BoundaryReused);
        }
        container = place.container;
    }
    Ok(())
}

fn leaf(part: &MessagePart<'_>, limits: &Limits, budget: &mut Budget) -> Result<Leaf, Refusal> {
    let mut keep = |name: &[&str]| {
        let bytes = name
            .iter()
            .fold(0_usize, |sum, piece| sum.saturating_add(piece.len()));
        if bytes > limits.name_bytes {
            return Err(Refusal::NameTooLong);
        }
        budget.hold_bytes(count(bytes))?;
        Ok(name.concat().into_bytes())
    };
    let content_type = part
        .content_type()
        .map(|kind| match kind.subtype() {
            Some(subtype) => keep(&[kind.ctype(), "/", subtype]),
            None => keep(&[kind.ctype()]),
        })
        .transpose()?;
    let file_name = part
        .attachment_name()
        .map(|name| keep(&[name]))
        .transpose()?;
    let described = Part {
        content_type,
        file_name,
        bytes: part.raw_body().len(),
    };
    Ok(if is_encoded_message(part) {
        Leaf::EncodedMessage(described)
    } else {
        Leaf::Content(described)
    })
}

/// Whether `part`, which the library did not open, is a message in a transfer encoding. An encoding
/// that the library does not know counts too, because another reader may know it.
///
/// A part without a content type is `Binary` only in a digest, where it is a message by default.
fn is_encoded_message(part: &MessagePart<'_>) -> bool {
    let encoded = part.encoding() != Encoding::None || !part.has_known_transfer_encoding();
    encoded
        && match part.content_type() {
            Some(kind) => {
                kind.ctype() == "message" && matches!(kind.subtype(), Some("rfc822" | "global"))
            }
            None => matches!(part.kind(), PartKind::Binary),
        }
}

fn index(part: &MessagePart<'_>) -> usize {
    usize::try_from(part.id()).unwrap_or(usize::MAX)
}
