use crate::{Limits, Refusal, Resource};

/// An amount of each thing that a [`Budget`] counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Amounts {
    /// Bytes held at any time during the check. What the parser library may take is reserved before it
    /// runs, and that part is an estimate; see [`crate::check`].
    pub bytes: u64,
    /// Parts, and places in the list of parts still to visit.
    pub items: u64,
    /// The greatest depth reached.
    pub depth: u64,
    /// Steps of work: one for each byte the guard reads, each time, each byte it hands to the library, and
    /// each byte it reserves for the library to decode in. The crate has no clock, so this is its bound on
    /// time.
    pub steps: u64,
}

/// The bound that INV-5 asks for. Every growth is charged before it happens, and a charge that does
/// not fit is refused and not counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Budget {
    given: Amounts,
    used: Amounts,
}

impl Budget {
    /// A budget of exactly `given`.
    #[must_use]
    pub fn new(given: Amounts) -> Self {
        Self {
            given,
            used: Amounts::default(),
        }
    }

    /// A budget that every message within `limits` fits in. It is good for one message.
    #[must_use]
    pub fn for_limits(limits: &Limits) -> Self {
        let message = count(limits.message_bytes);
        let parts = count(limits.parts);
        let names = parts
            .saturating_mul(count(limits.name_bytes))
            .saturating_mul(2);
        let decoding = count(limits.decoding_bytes);
        // Each part looks at the boundaries around it.
        let boundaries = count(limits.depth)
            .saturating_mul(message)
            .saturating_mul(DECODED);
        Self::new(Amounts {
            bytes: library_bytes(limits.message_bytes, limits.message_bytes, limits)
                .saturating_add(decoding)
                .saturating_add(names)
                .saturating_add(parts.saturating_mul(PART_BYTES)),
            items: parts.saturating_mul(2),
            depth: count(limits.depth),
            // The scan of the top-level block, the search for the fields to decode, the count of bytes
            // that are not ASCII, the library, the scan of every block, the count of parameters, and the
            // search for a name.
            steps: message
                .saturating_mul(7)
                .saturating_add(decoding)
                .saturating_add(boundaries),
        })
    }

    /// What the budget was made with.
    #[must_use]
    pub fn given(&self) -> Amounts {
        self.given
    }

    /// What has been charged so far. It never exceeds what the budget was given.
    #[must_use]
    pub fn used(&self) -> Amounts {
        self.used
    }

    pub(crate) fn hold_bytes(&mut self, bytes: u64) -> Result<(), Refusal> {
        charge(
            &mut self.used.bytes,
            self.given.bytes,
            bytes,
            Resource::Bytes,
        )
    }

    pub(crate) fn hold_items(&mut self, items: usize) -> Result<(), Refusal> {
        charge(
            &mut self.used.items,
            self.given.items,
            count(items),
            Resource::Items,
        )
    }

    pub(crate) fn work(&mut self, steps: usize) -> Result<(), Refusal> {
        charge(
            &mut self.used.steps,
            self.given.steps,
            count(steps),
            Resource::Steps,
        )
    }

    pub(crate) fn reach_depth(&mut self, depth: usize) -> Result<(), Refusal> {
        let depth = count(depth);
        if depth > self.given.depth {
            return Err(Refusal::BudgetSpent(Resource::Depth));
        }
        self.used.depth = self.used.depth.max(depth);
        Ok(())
    }
}

/// How many bytes `mail-parser` 1.1.2 can make of one byte of a parameter value. It decodes in two
/// stages, and in each a byte becomes at most one character of three bytes:
/// 1. it stores the value as text, with U+FFFD for each invalid byte, or decodes an encoded word;
/// 2. it takes the bytes of that text for text in the charset of an extended parameter, as in
///    `boundary*=tis-620''...`.
const DECODED: u64 = 9;

/// What the guard itself keeps for one part, names aside: its place in the outline and its entry in
/// the result.
pub(crate) const PART_BYTES: u64 = 256;

/// A buffer that has just grown holds twice its contents, and for a moment the old buffer is there too.
pub(crate) const GROWTH: u64 = 3;

/// The memory that `mail-parser` 1.1.2 may hold for a message of `len` bytes, of which `non_ascii` are
/// not ASCII. Not counted are the message itself and what [`crate::decoding::decoding_bytes`]
/// estimates. It is an estimate from its source.
///
/// - Text: it copies a header name or value only to repair it. An invalid byte becomes a character of
///   three bytes, and any other stays one byte. So 6 covers ASCII, and the rest needs 9 with [`GROWTH`].
/// - Tables: under 40 bytes were measured for a field. The rest is room for growth and for values.
pub(crate) fn library_bytes(len: usize, non_ascii: usize, limits: &Limits) -> u64 {
    let fields = count(len.min(limits.all_header_fields()));
    let parts = count(len.min(limits.parts));
    count(len)
        .saturating_mul(6)
        .saturating_add(count(non_ascii).saturating_mul(3))
        .saturating_add(fields.saturating_mul(192))
        .saturating_add(parts.saturating_mul(256))
}

pub(crate) fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn charge(used: &mut u64, given: u64, amount: u64, resource: Resource) -> Result<(), Refusal> {
    match used.checked_add(amount) {
        Some(total) if total <= given => {
            *used = total;
            Ok(())
        }
        _ => Err(Refusal::BudgetSpent(resource)),
    }
}
