//! The bytes of a journal, of a mark and of the store file (SCR-097, section 2), and the reader's table (section 4).

use std::fmt;
use std::io::{ErrorKind, Read};
use std::time::Duration;

use blake3::{Hash, Hasher};

use super::{Budget, FileName, Id, Unread};
use crate::DelayNotice;
use crate::queue::{End, Fact, MAX_RECIPIENTS, Outcome, Queue, Report};

/// The most bytes of a parcel (SCR-060).
pub const MAX_PARCEL: u32 = 75_497_472;
/// The most lines of a journal. A higher bound needs a new `ver`: an older program would mark such a journal.
pub const MAX_LINES: u32 = 16_384;

const HASH: usize = blake3::OUT_LEN;
/// The magic and `ver`.
pub(super) const START: usize = 5;
const VER: u8 = 1;
pub(super) const HEAD: usize = 162;
pub(super) const LINE: usize = 257;
const HASHED: usize = LINE - HASH;
pub(super) const MAX_JOURNAL: usize = HEAD + LINE * MAX_LINES as usize;

pub(super) const STORE_FILE: usize = 53;
pub(super) const MARK: usize = 45;

pub(super) const STORE_MAGIC: [u8; 4] = *b"VOS1";
pub(super) const JOURNAL_MAGIC: [u8; 4] = *b"VOJ1";
pub(super) const MARK_MAGIC: [u8; 4] = *b"VOL1";

/// The first line of a journal: what is known at the acceptance. Every time is in seconds since 1970 UTC.
#[derive(Clone, PartialEq, Eq)]
pub struct Head {
    pub name: FileName,
    pub key_id: [u8; 32],
    /// The bytes of the parcel.
    pub size: u32,
    pub accepted: u64,
    pub key_ends: u64,
    pub recipients: u8,
    /// The hash of the parcel.
    pub parcel: [u8; 32],
}

/// Without a field: it holds the ids.
impl fmt::Debug for Head {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Head(..)")
    }
}

impl Head {
    #[doc(hidden)]
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = JOURNAL_MAGIC.to_vec();
        bytes.push(VER);
        bytes.extend(self.name.number.to_be_bytes());
        bytes.extend(self.name.id.submission);
        bytes.extend(self.name.id.account);
        bytes.extend(self.key_id);
        bytes.extend(self.size.to_be_bytes());
        bytes.extend(self.accepted.to_be_bytes());
        bytes.extend(self.key_ends.to_be_bytes());
        bytes.push(self.recipients);
        bytes.extend(self.parcel);
        with_hash(bytes)
    }

    fn decode(bytes: &[u8; HEAD]) -> Self {
        Self {
            name: FileName {
                number: u64::from_be_bytes(array(bytes, 5)),
                id: Id {
                    submission: array(bytes, 13),
                    account: array(bytes, 29),
                },
            },
            key_id: array(bytes, 45),
            size: u32::from_be_bytes(array(bytes, 77)),
            accepted: u64::from_be_bytes(array(bytes, 81)),
            key_ends: u64::from_be_bytes(array(bytes, 89)),
            recipients: bytes[97],
            parcel: array(bytes, 98),
        }
    }

    /// Whether every field is one that the table of the head allows.
    fn fits(&self) -> bool {
        self.name.number != 0
            && (1..=MAX_PARCEL).contains(&self.size)
            && self.key_ends >= self.accepted
            && (1..=MAX_RECIPIENTS).contains(&self.recipients)
    }
}

/// One line of a journal.
#[derive(Clone, PartialEq, Eq)]
pub enum Line {
    Fact(Fact),
    /// The final dot of a transaction with these recipients is about to be sent. The dot waits for its sync.
    BeforeDot(Vec<u8>),
    /// The vault confirmed the final code.
    OutDone,
}

/// Without what the line says: it can hold a delivery id.
impl fmt::Debug for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Fact(_) => "Fact(..)",
            Self::BeforeDot(_) => "BeforeDot(..)",
            Self::OutDone => "OutDone",
        })
    }
}

impl Line {
    /// The bytes behind a line or head with the hash `before`, or `None` for a line that cannot be written:
    /// it names nobody, a place twice or above 99, or has a reply code that is none.
    #[doc(hidden)]
    #[must_use]
    pub fn encode(&self, before: &[u8; 32]) -> Option<[u8; LINE]> {
        const NAMED: u16 = 1;
        let mut age = Duration::ZERO;
        let mut id = [0; 16];
        let mut slots = Vec::new();
        let named = |places: &[u8]| places.iter().map(|place| (*place, NAMED)).collect();
        let (kind, has_slots) = match self {
            Self::Fact(Fact::Attempted { ended, results }) => {
                age = *ended;
                for (place, outcome) in results {
                    slots.push((*place, encode_result(*outcome)?));
                }
                (1, true)
            }
            Self::Fact(Fact::ClockSetBack(to)) => {
                age = *to;
                (2, false)
            }
            Self::Fact(Fact::Reserved { id: new, report }) => {
                id = *new;
                match report {
                    Report::Delay(DelayNotice::OneDay) => (3, false),
                    Report::Delay(DelayNotice::ThreeDays) => (4, false),
                    Report::Bounce(places) => {
                        slots = named(places);
                        (5, true)
                    }
                }
            }
            Self::Fact(Fact::Stored(stored)) => {
                id = *stored;
                (6, false)
            }
            Self::Fact(Fact::Ended(End::Delivered)) => (7, false),
            Self::Fact(Fact::Ended(End::Undelivered)) => (8, false),
            Self::Fact(Fact::Ended(End::Lost)) => (9, false),
            Self::OutDone => (10, false),
            Self::BeforeDot(places) => {
                slots = named(places);
                (11, true)
            }
        };
        if slots.is_empty() == has_slots {
            return None;
        }
        let mut bytes = [0; LINE];
        bytes[0] = kind;
        bytes[1..9].copy_from_slice(&age.as_secs().to_be_bytes());
        bytes[9..25].copy_from_slice(&id);
        let (places, _) = bytes[25..HASHED].as_chunks_mut();
        for (place, value) in slots {
            let slot = places.get_mut(usize::from(place))?;
            if *slot != [0; 2] {
                return None;
            }
            *slot = value.to_be_bytes();
        }
        let hash = chain(before, &bytes[..HASHED]);
        bytes[HASHED..].copy_from_slice(hash.as_bytes());
        Some(bytes)
    }

    /// The line of these bytes, whose hash was checked. Everything that [`Line::encode`] would not write is
    /// refused.
    fn decode(bytes: &[u8; LINE], before: &[u8; 32], recipients: u8) -> Option<Self> {
        let age = Duration::from_secs(u64::from_be_bytes(array(bytes, 1)));
        let id = array(bytes, 9);
        let slots: Vec<(u8, u16)> = (0..)
            .zip(bytes[25..HASHED].as_chunks().0)
            .map(|(place, slot)| (place, u16::from_be_bytes(*slot)))
            .filter(|(_, value)| *value != 0)
            .collect();
        if slots.last().is_some_and(|(place, _)| *place >= recipients) {
            return None;
        }
        let places = || slots.iter().map(|(place, _)| *place).collect();
        let reserved = |report| Self::Fact(Fact::Reserved { id, report });
        let line = match bytes[0] {
            1 => {
                let results = slots
                    .iter()
                    .map(|(place, value)| Some((*place, decode_result(*value)?)));
                Self::Fact(Fact::Attempted {
                    ended: age,
                    results: results.collect::<Option<_>>()?,
                })
            }
            2 => Self::Fact(Fact::ClockSetBack(age)),
            3 => reserved(Report::Delay(DelayNotice::OneDay)),
            4 => reserved(Report::Delay(DelayNotice::ThreeDays)),
            5 => reserved(Report::Bounce(places())),
            6 => Self::Fact(Fact::Stored(id)),
            7 => Self::Fact(Fact::Ended(End::Delivered)),
            8 => Self::Fact(Fact::Ended(End::Undelivered)),
            9 => Self::Fact(Fact::Ended(End::Lost)),
            10 => Self::OutDone,
            11 => Self::BeforeDot(places()),
            _ => return None,
        };
        // What the line leaves out has to be 0, as it is when the line is written.
        (line.encode(before)? == *bytes).then_some(line)
    }
}

fn encode_result(outcome: Outcome) -> Option<u16> {
    let (class, code) = match outcome {
        Outcome::Delivered(code) => (1, Some(code)),
        Outcome::Failed(code) => (2, code),
        Outcome::Deferred(code) => (3, code),
        Outcome::Unanswered => (4, None),
    };
    match code {
        None => Some(class << 12),
        Some(code @ 100..=999) => Some(class << 12 | code),
        Some(_) => None,
    }
}

/// A code out of range comes back too: [`encode_result`] refuses it.
fn decode_result(value: u16) -> Option<Outcome> {
    let code = Some(value & 0xfff).filter(|code| *code != 0);
    match (value >> 12, code) {
        (1, Some(code)) => Some(Outcome::Delivered(code)),
        (2, code) => Some(Outcome::Failed(code)),
        (3, code) => Some(Outcome::Deferred(code)),
        (4, None) => Some(Outcome::Unanswered),
        _ => None,
    }
}

/// How far a message is, by the lines of its journal.
#[derive(Clone, PartialEq, Eq)]
pub(super) enum Progress {
    Open {
        queue: Queue,
        /// The recipients of a line before the dot that has no result behind it yet.
        before_dot: Vec<u8>,
    },
    Ended {
        end: End,
        out_done: bool,
    },
}

/// What the store keeps in memory of a journal.
#[doc(hidden)]
#[derive(Clone, PartialEq, Eq)]
pub struct Journal {
    pub(super) head: Head,
    pub(super) progress: Progress,
    pub(super) lines: u32,
    /// The hash at the end of the head or of the last line.
    pub(super) last: [u8; 32],
}

impl Journal {
    /// The journal of a message at its acceptance, or `None` for a head that the reader would refuse.
    pub(super) fn new(head: Head) -> Option<Self> {
        if !head.fits() {
            return None;
        }
        let key_ends = Duration::from_secs(head.key_ends - head.accepted);
        let bytes = head.encode();
        Some(Self {
            progress: Progress::Open {
                queue: Queue::new(head.recipients, key_ends).ok()?,
                before_dot: Vec::new(),
            },
            lines: 0,
            last: array(&bytes, HEAD - HASH),
            head,
        })
    }

    pub(super) fn len(&self) -> u64 {
        HEAD as u64 + LINE as u64 * u64::from(self.lines)
    }

    /// Adds a line, or says `None` if the queue or the order of the lines refuses it. After that `self` is of no
    /// more use.
    fn add(&mut self, line: &Line, hash: [u8; 32]) -> Option<()> {
        match (&mut self.progress, line) {
            (Progress::Open { queue, before_dot }, Line::Fact(fact)) => {
                if !before_dot.is_empty() {
                    let Fact::Attempted { results, .. } = fact else {
                        return None;
                    };
                    let has_result = |named| results.iter().any(|(place, _)| place == named);
                    if !before_dot.iter().all(has_result) {
                        return None;
                    }
                    before_dot.clear();
                }
                queue.apply(fact).ok()?;
                if let Fact::Ended(end) = fact {
                    self.progress = Progress::Ended {
                        end: *end,
                        out_done: false,
                    };
                }
            }
            (Progress::Open { before_dot, .. }, Line::BeforeDot(places))
                if before_dot.is_empty() =>
            {
                before_dot.clone_from(places);
            }
            (Progress::Ended { out_done, .. }, Line::OutDone) if !*out_done => *out_done = true,
            _ => return None,
        }
        self.lines += 1;
        self.last = hash;
        Some(())
    }

    /// The journal with this line behind it, the bytes of the line, and the line as a reader gives it back: ages in
    /// whole seconds, places in ascending order. `None` if a reader would call the journal damaged.
    pub(super) fn with(&self, line: &Line) -> Option<(Self, [u8; LINE], Line)> {
        let bytes = line.encode(&self.last)?;
        let stored = Line::decode(&bytes, &self.last, self.head.recipients)?;
        let mut next = self.clone();
        next.add(&stored, array(&bytes, HASHED))?;
        Some((next, bytes, stored))
    }
}

/// What the reader found.
#[doc(hidden)]
pub struct Stored {
    pub(super) journal: Journal,
    pub lines: Vec<Line>,
    /// The bytes of a torn line behind the last whole one.
    pub torn: usize,
}

impl Stored {
    /// The bytes without the torn line. For the fuzz target and the tests.
    #[doc(hidden)]
    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        let mut bytes = self.journal.head.encode();
        for line in &self.lines {
            let before = array(&bytes, bytes.len() - HASH);
            bytes.extend(line.encode(&before)?);
        }
        Some(bytes)
    }
}

/// Reads a journal of `len` bytes, by the table of SCR-097, section 4. Not for callers: public for the fuzz target.
///
/// # Errors
///
/// [`Unread::Damaged`] and [`Unread::BadLastLine`] refuse the file, and [`Unread::NewerVersion`] says nothing else of
/// it. The other two say nothing about the file.
#[doc(hidden)]
pub fn read_journal(
    mut file: impl Read,
    len: u64,
    name: &FileName,
    budget: &mut Budget,
) -> Result<Stored, Unread> {
    let len = usize::try_from(len).map_err(|_| Unread::Damaged)?;
    if !(HEAD..=MAX_JOURNAL).contains(&len) {
        return Err(Unread::Damaged);
    }
    budget.charge(HEAD)?;
    let mut bytes = [0; HEAD];
    fill(&mut file, &mut bytes)?;
    check_start(&bytes, JOURNAL_MAGIC)?;
    check_hash(&bytes)?;
    let head = Head::decode(&bytes);
    if head.name != *name {
        return Err(Unread::Damaged);
    }
    let mut journal = Journal::new(head).ok_or(Unread::Damaged)?;
    let whole = (len - HEAD) / LINE;
    let mut lines = Vec::new();
    for number in 1..=whole {
        budget.charge(LINE)?;
        let mut bytes = [0; LINE];
        fill(&mut file, &mut bytes)?;
        let hash = array(&bytes, HASHED);
        if chain(&journal.last, &bytes[..HASHED]) != Hash::from_bytes(hash) {
            return Err(if number == whole {
                Unread::BadLastLine
            } else {
                Unread::Damaged
            });
        }
        let line =
            Line::decode(&bytes, &journal.last, journal.head.recipients).ok_or(Unread::Damaged)?;
        journal.add(&line, hash).ok_or(Unread::Damaged)?;
        lines.push(line);
    }
    Ok(Stored {
        journal,
        lines,
        torn: (len - HEAD) % LINE,
    })
}

/// The bytes of a mark.
pub(super) fn encode_mark(found: u64) -> Vec<u8> {
    with_hash([&MARK_MAGIC[..], &[VER], &found.to_be_bytes()].concat())
}

/// The bytes of a store file.
pub(super) fn encode_store(name: [u8; 16]) -> Vec<u8> {
    with_hash([&STORE_MAGIC[..], &[VER], &name].concat())
}

/// The time in a mark.
pub(super) fn read_mark(file: impl Read, len: u64) -> Result<u64, Unread> {
    let bytes = read_small::<MARK>(file, len, MARK_MAGIC)?;
    Ok(u64::from_be_bytes(array(&bytes, START)))
}

/// The name in a store file.
pub(super) fn read_store(file: impl Read, len: u64) -> Result<[u8; 16], Unread> {
    let bytes = read_small::<STORE_FILE>(file, len, STORE_MAGIC)?;
    Ok(array(&bytes, START))
}

/// Looks at the magic and `ver` only.
pub(super) fn read_start(file: &mut impl Read, len: u64, magic: [u8; 4]) -> Result<(), Unread> {
    take_start(file, len, magic, &mut Budget::of_file(len, START)).map(|_| ())
}

fn take_start(
    file: &mut impl Read,
    len: u64,
    magic: [u8; 4],
    budget: &mut Budget,
) -> Result<[u8; START], Unread> {
    if len < START as u64 {
        return Err(Unread::Damaged);
    }
    budget.charge(START)?;
    let mut start = [0; START];
    fill(file, &mut start)?;
    check_start(&start, magic)?;
    Ok(start)
}

/// A file of exactly `N` bytes: a store file or a mark.
fn read_small<const N: usize>(
    mut file: impl Read,
    len: u64,
    magic: [u8; 4],
) -> Result<[u8; N], Unread> {
    let mut budget = Budget::of_file(len, N);
    let start = take_start(&mut file, len, magic, &mut budget)?;
    if len != N as u64 {
        return Err(Unread::Damaged);
    }
    budget.charge(N - START)?;
    let mut bytes = [0; N];
    bytes[..START].copy_from_slice(&start);
    fill(&mut file, &mut bytes[START..])?;
    check_hash(&bytes)?;
    Ok(bytes)
}

/// Fills the whole buffer. A file that ends before that is damaged, since its length was known.
fn fill(file: &mut impl Read, buffer: &mut [u8]) -> Result<(), Unread> {
    file.read_exact(buffer).map_err(|error| match error.kind() {
        ErrorKind::UnexpectedEof => Unread::Damaged,
        _ => Unread::Io(error),
    })
}

fn check_start(bytes: &[u8], magic: [u8; 4]) -> Result<(), Unread> {
    match bytes.strip_prefix(&magic) {
        Some([VER, ..]) => Ok(()),
        Some(_) => Err(Unread::NewerVersion),
        None => Err(Unread::Damaged),
    }
}

/// The last 32 bytes are the hash of those before them.
fn check_hash(bytes: &[u8]) -> Result<(), Unread> {
    match bytes.split_last_chunk() {
        Some((hashed, hash)) if blake3::hash(hashed) == Hash::from_bytes(*hash) => Ok(()),
        _ => Err(Unread::Damaged),
    }
}

fn with_hash(mut bytes: Vec<u8>) -> Vec<u8> {
    let hash = blake3::hash(&bytes);
    bytes.extend(hash.as_bytes());
    bytes
}

fn chain(before: &[u8; 32], line: &[u8]) -> Hash {
    Hasher::new().update(before).update(line).finalize()
}

/// `N` bytes from `at` on. The callers know that they are there.
fn array<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    std::array::from_fn(|index| bytes[at + index])
}
