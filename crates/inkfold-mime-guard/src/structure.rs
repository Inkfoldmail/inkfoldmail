use std::fmt;

use mail_parser::{
    Encoding, HeaderForm, HeaderName, MessageParser, MessagePart, PartFlags, PartKind,
};

use crate::{
    Budget, Limits, Refusal,
    budget::{count, library_bytes},
    headers,
    outline::{Place, outline},
};

/// What a message within the limits is made of.
///
/// It describes the message **as a reader with the guard's settings of `mail-parser` sees it**, and no
/// other reader; see [`crate::check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Structure {
    /// Parts in the whole message, containers and the root part included.
    pub parts: usize,
    /// The greatest number of containers around a part; see [`Limits::depth`].
    pub depth: usize,
    /// Whether a delimiter line is missing, or was found only in the middle of a line, or a part has more
    /// than one `Content-Type` or more than one `Content-Transfer-Encoding` field. Another reader may
    /// divide such a message differently.
    pub damaged: bool,
    /// The parts that hold no other part, in the order of the message.
    pub leaves: Vec<Leaf>,
}

/// A part that holds no other part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Leaf {
    /// Content of any type. A `message/*` part other than `message/rfc822` and `message/global`, such as
    /// `message/news`, is content too: it is not opened, and another reader may find parts in it.
    Content(Part),
    /// A message inside the message that is base64 or quoted-printable encoded, and that the guard
    /// did not open. **Nothing inside it has been checked.** Whoever decodes it must pass the decoded
    /// bytes through [`crate::check`] before parsing them (SCR-012).
    EncodedMessage(Part),
    /// A part that calls itself a multipart and that the library could not open: its boundary is
    /// missing, empty, not valid text, never used, or lost behind too many parameters. **What is
    /// inside it has not been checked**, and another reader may find parts there.
    UnopenedMultipart(Part),
}

/// The file name of a part, as far as the guard can tell.
///
/// One name is reported, and a mail client may show another: the first `filename` parameter of the
/// last `Content-Disposition` field, or without one the first `name` parameter of the last
/// `Content-Type` field. Further names, a `filename*` next to a `filename` among them, are not
/// reported.
#[derive(Clone, PartialEq, Eq)]
pub enum FileName {
    /// The part has no file name, and none of its `Content-Type` and `Content-Disposition` fields holds
    /// the word `name`.
    Absent,
    /// The guard cannot tell whether there is a file name, or whether it is whole. Treat it as a name
    /// that could be anything. There are two causes:
    /// - The library drops the parameters of a field after the 1,000th without saying so, and a field of
    ///   this part may have that many.
    /// - The library gives no name, and yet a field holds the word `name`. It uses the last field of a
    ///   kind only, and none that has parameters but no type.
    Undetermined,
    /// The name. The library has decoded it, and has put U+FFFD in place of bytes that are not valid
    /// text.
    Named(Vec<u8>),
}

/// Shows no message data (INV-7).
impl fmt::Debug for FileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Absent => "Absent",
            Self::Undetermined => "Undetermined",
            Self::Named(_) => "Named(..)",
        })
    }
}

/// The description of one part.
///
/// The content type and the file name come from the sender. They are untrusted bytes, and neither has
/// been judged: a file name may hold path separators, control characters or a misleading extension.
#[derive(Clone, PartialEq, Eq)]
pub struct Part {
    /// The content type, as `type/subtype` in lower case, if the part declares one.
    pub content_type: Option<Vec<u8>>,
    /// The file name; see [`FileName`] for which one.
    pub file_name: FileName,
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
const UNREAD_FIELDS: [&str; 33] = [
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
    "Subject",
    "To",
];

/// Parses `message` and applies the limits to every part. The library may take `decoding` bytes to decode
/// the fields that describe content, and their copies take time as well.
pub(crate) fn read(
    message: &[u8],
    decoding: u64,
    limits: &Limits,
    budget: &mut Budget,
) -> Result<Structure, Refusal> {
    budget.work(message.len())?;
    let non_ascii = message
        .iter()
        .map(|byte| usize::from(!byte.is_ascii()))
        .sum();
    budget.work(message.len())?;
    budget.work(usize::try_from(decoding).unwrap_or(usize::MAX))?;
    budget.hold_bytes(library_bytes(message.len(), non_ascii, limits).saturating_add(decoding))?;
    let parsed = parser(limits)
        .parse(message)
        .ok_or(Refusal::HeaderBlockMissing)?;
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
        damaged: false,
        leaves: Vec::with_capacity(places.len()),
    };
    for place in &places {
        let part = table.get(place.id).ok_or(Refusal::StructureUnreadable)?;
        headers::check_block(part.raw_headers(), limits, budget)?;
        refuse_what_was_cut_off(part, place, limits)?;
        refuse_a_reused_boundary(part, place, &places, &table, budget)?;
        found.depth = found.depth.max(place.depth);
        found.damaged |= part.flags().intersects(
            PartFlags::FALLBACK_DELIMITER | PartFlags::MISSING_DELIMITER | PartFlags::UNTERMINATED,
        ) || repeats_a_deciding_field(part);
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

/// The library uses the last of several fields of a kind, and another reader may use the first.
fn repeats_a_deciding_field(part: &MessagePart<'_>) -> bool {
    [HeaderName::ContentType, HeaderName::ContentTransferEncoding]
        .into_iter()
        .any(|name| part.headers().all(name).nth(1).is_some())
}

/// Compares the boundary that `part` declares with those of the multiparts around it, by
/// [`share_a_delimiter`]. A part that the library could not open as a multipart counts too, because
/// another reader may open it.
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
        let around = table.get(place.id).and_then(MessagePart::boundary);
        if around.is_some_and(|around| share_a_delimiter(around, boundary)) {
            return Err(Refusal::BoundaryReused);
        }
        container = place.container;
    }
    Ok(())
}

/// Whether one line can be a delimiter of both boundaries. The library takes `--` and the boundary for
/// a delimiter if the line ends there, or if a blank or `--` follows, whatever comes after that.
///
/// The library does not trim. The blanks at the end are left out for the readers that strip them from a
/// boundary, for which `"b "` and `b` are the same. So `"b "` around `"b x"` is refused as well.
fn share_a_delimiter(one: &str, other: &str) -> bool {
    let trim = |boundary: &'_ str| boundary.trim_end_matches([' ', '\t']).len();
    let (one, other) = (
        one.get(..trim(one)).unwrap_or(one),
        other.get(..trim(other)).unwrap_or(other),
    );
    let (short, long) = if one.len() <= other.len() {
        (one, other)
    } else {
        (other, one)
    };
    long.strip_prefix(short).is_some_and(|rest| {
        rest.is_empty() || rest.starts_with("--") || rest.starts_with([' ', '\t'])
    })
}

fn leaf(part: &MessagePart<'_>, limits: &Limits, budget: &mut Budget) -> Result<Leaf, Refusal> {
    let parameters_may_be_missing = parameters_may_be_missing(part, budget)?;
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
    let file_name = match part.attachment_name() {
        _ if parameters_may_be_missing => FileName::Undetermined,
        Some(name) => FileName::Named(keep(&[name])?),
        None if mentions_a_name(part, budget)? => FileName::Undetermined,
        None => FileName::Absent,
    };
    let described = Part {
        content_type,
        file_name,
        bytes: part.raw_body().len(),
    };
    Ok(if is_encoded_message(part) {
        Leaf::EncodedMessage(described)
    } else if is_unopened_multipart(part) {
        Leaf::UnopenedMultipart(described)
    } else {
        Leaf::Content(described)
    })
}

/// Whether the library would have decoded and opened `part` if we let it. A part without a content
/// type is `Binary` only in a digest, where it is a message by default.
fn is_encoded_message(part: &MessagePart<'_>) -> bool {
    part.encoding() != Encoding::None
        && match part.content_type() {
            Some(kind) => {
                kind.ctype() == "message" && matches!(kind.subtype(), Some("rfc822" | "global"))
            }
            None => matches!(part.kind(), PartKind::Binary),
        }
}

fn is_unopened_multipart(part: &MessagePart<'_>) -> bool {
    !part.is_multipart()
        && part
            .content_type()
            .is_some_and(|kind| kind.ctype() == "multipart")
}

/// How many parameters `mail-parser` 1.1.2 keeps of one field. It drops the rest and sets no flag.
const LIBRARY_PARAMETERS: usize = 1_000;

/// Whether a field of `part` that can hold a file name may have reached [`LIBRARY_PARAMETERS`].
///
/// The library counts in two places, and each time a different byte of the field pays for it:
/// - when a value ends, and a value starts only at an `=` after its name;
/// - at a quote mark in a value such as `utf-8'en'name`, for the language.
///
/// So it never counts more than there are `=` and `'` in the field. There can be fewer, and then a
/// name that was read in full is called undetermined.
fn parameters_may_be_missing(part: &MessagePart<'_>, budget: &mut Budget) -> Result<bool, Refusal> {
    any_naming_field(part, budget, |value| {
        let marks = value.iter().filter(|byte| matches!(byte, b'=' | b'\''));
        marks.count() >= LIBRARY_PARAMETERS
    })
}

/// Whether a field of `part` that can hold a file name holds the word `name`, which ends `filename` too.
fn mentions_a_name(part: &MessagePart<'_>, budget: &mut Budget) -> Result<bool, Refusal> {
    any_naming_field(part, budget, |value| {
        value
            .windows(4)
            .any(|word| word.eq_ignore_ascii_case(b"name"))
    })
}

/// Whether `test` holds for a `Content-Type` or a `Content-Disposition` value of `part`, every one of
/// them included, not only the one that the library uses.
fn any_naming_field(
    part: &MessagePart<'_>,
    budget: &mut Budget,
    test: impl Fn(&[u8]) -> bool,
) -> Result<bool, Refusal> {
    let headers = part.headers();
    let fields = headers
        .all(HeaderName::ContentType)
        .chain(headers.all(HeaderName::ContentDisposition));
    for field in fields {
        let value = field.raw_value();
        budget.work(value.len())?;
        if test(value) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn index(part: &MessagePart<'_>) -> usize {
    usize::try_from(part.id()).unwrap_or(usize::MAX)
}
