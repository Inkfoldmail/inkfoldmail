//! The plaintext of the envelope (SCR-004, part a): its 17 fields, their limits and their one form as bytes.
//!
//! The bytes are postcard, by the rule of SCR-036, decision 5. The order of the fields in `Wire` is the order of
//! their bytes, and there is no version inside: any change to a field, a limit, a number or the order takes a
//! new `ver` of the container. **Not reviewed by a cryptographer.** All text is borrowed.

use std::fmt;
use std::marker::PhantomData;
use std::net::IpAddr;

use postcard::ser_flavors::{Flavor, Size};
use serde::de::{Error as _, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::Budget;

#[cfg(test)]
mod tests;

/// The bytes of the largest plaintext: every list and text at its limit.
pub const LARGEST_PLAINTEXT: usize = 63_951;

// The limits of SCR-004, P3 and P6. Items of a list:
const FROM: usize = 4;
const TO: usize = 32;
const CC: usize = 32;
const IN_REPLY_TO: usize = 4;
const REFERENCES: usize = 16;
const ATTACHMENTS: usize = 32;
const RCPT_TO: usize = 16;
const DKIM: usize = 8;
// Bytes of a text:
const PERSON: usize = 128;
const ADDRESS: usize = 320;
const SUBJECT: usize = 1_000;
const MESSAGE_ID: usize = 512;
const FILE_NAME: usize = 255;
const MIME: usize = 127;
const DOMAIN: usize = 253;
/// Unicode scalar values, not bytes.
const SNIPPET: usize = 200;

/// What an envelope says about its message. [`Self::fit`] brings values to their limits, [`Self::write`] makes
/// the bytes for [`crate::seal`], and [`Self::read`] takes them from what [`crate::open`] gave.
///
/// The text is the sender's and hostile. A reader never takes an empty value for "there is none" while its bit
/// of [`Cut`] is set.
#[derive(Clone, PartialEq, Eq)]
pub struct Plaintext<'a> {
    /// At most 4.
    pub from: Vec<Address<'a>>,
    /// At most 32.
    pub to: Vec<Address<'a>>,
    /// At most 32.
    pub cc: Vec<Address<'a>>,
    /// At most 1,000 bytes.
    pub subject: &'a str,
    /// Seconds since 1970-01-01 UTC. `None` never means that the message has no date.
    pub date: Option<u64>,
    /// At most 512 bytes, without `<` and `>`.
    pub message_id: &'a str,
    /// At most 4, each as `message_id`.
    pub in_reply_to: Vec<&'a str>,
    /// At most 16, each as `message_id`.
    pub references: Vec<&'a str>,
    /// At most 200 characters. Empty never means that the message has no text.
    pub snippet: &'a str,
    /// At most 32.
    pub attachments: Vec<Attachment<'a>>,
    /// `None`: nothing was checked. It counts only under a valid seal of the edge.
    pub auth_summary: Option<AuthResults<'a>>,
    /// `None`: nothing was scored.
    pub spam_score: Option<u32>,
    /// At most 320 bytes. Empty is `<>`, a bounce, unless [`Cut::MAIL_FROM`] is set.
    pub mail_from: &'a str,
    /// At most 16 of 320 bytes: this account's own addresses and no other.
    pub rcpt_to: Vec<&'a str>,
    /// 0, 3 or 8 bytes, as [`ip_net`] makes them. Empty: no foreign host sent the message.
    pub ip_net: &'a [u8],
    /// Of the whole message, before padding and encryption.
    pub content_sha256: [u8; 32],
    /// The fields that are not whole.
    pub cut: Cut,
}

/// A sender or a recipient, as the header names them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address<'a> {
    /// At most 128 bytes.
    pub name: &'a str,
    /// At most 320 bytes.
    pub addr: &'a str,
}

/// A part of the message that is no plain text to read.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Attachment<'a> {
    /// At most 255 bytes. Empty: there is none. `None`: the edge cannot tell whether there is one.
    pub name: Option<&'a str>,
    /// At most 127 bytes.
    pub mime: &'a str,
    /// The length as received, before any transfer encoding is removed.
    pub size: u32,
}

/// The results of the sender checks (SCR-004, P6).
#[derive(Clone, PartialEq, Eq)]
pub struct AuthResults<'a> {
    /// 0 to 7.
    pub spf: CheckResult,
    /// At most 253 bytes: the domain that SPF was about.
    pub spf_domain: &'a str,
    /// At most 8. [`Plaintext::fit`] puts those that pass first.
    pub dkim: Vec<Signature<'a>>,
    /// 0, 2, 3 or 7.
    pub arc: CheckResult,
    /// 0, 2, 3, 5, 6, 7 or 8.
    pub dmarc: CheckResult,
    /// At most 253 bytes: the domain of the `From` field.
    pub from_domain: &'a str,
    /// Two bits are the caller's, four are set by the cutting.
    pub marks: Marks,
    /// 0 to 3.
    pub policy: Policy,
}

/// One DKIM signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature<'a> {
    /// 1, 2, 3, 5, 6 or 7.
    pub result: CheckResult,
    /// At most 253 bytes. Empty with [`Marks::DKIM_DOMAIN`] clear: the field could not be read.
    pub domain: &'a str,
}

/// A number of the one list of results. Each field takes only its own numbers of it. No `enum`, because the
/// bytes are these numbers and not the position of a variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckResult(pub u8);

impl CheckResult {
    pub const NONE: Self = Self(0);
    pub const NEUTRAL: Self = Self(1);
    pub const PASS: Self = Self(2);
    pub const FAIL: Self = Self(3);
    pub const SOFTFAIL: Self = Self(4);
    pub const TEMPERROR: Self = Self(5);
    pub const PERMERROR: Self = Self(6);
    /// Stopped at a limit of ours. Never shown as a pass, and not the sender's fault.
    pub const STOPPED: Self = Self(7);
    /// Not exactly one `From` field with exactly one address.
    pub const NO_SINGLE_FROM: Self = Self(8);
}

/// The DMARC policy in effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy(pub u8);

impl Policy {
    pub const NOT_KNOWN: Self = Self(0);
    pub const NONE: Self = Self(1);
    pub const QUARANTINE: Self = Self(2);
    pub const REJECT: Self = Self(3);
}

/// One bit for each field of which something was cut, emptied, left out or not read. Every value is valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cut(pub u8);

impl Cut {
    pub const FROM: Self = Self(0x01);
    pub const TO: Self = Self(0x02);
    pub const CC: Self = Self(0x04);
    pub const SUBJECT: Self = Self(0x08);
    /// `message_id`, `in_reply_to` and `references` together.
    pub const IDS: Self = Self(0x10);
    /// Not for an undetermined name or a part that was not opened.
    pub const ATTACHMENTS: Self = Self(0x20);
    pub const RCPT_TO: Self = Self(0x40);
    /// With an empty `mail_from`: a sender too long to write, and no bounce.
    pub const MAIL_FROM: Self = Self(0x80);
    /// For a writer that read no header field: bits 0 to 4.
    pub const NO_HEADER_FIELDS: Self = Self(0x1f);
}

/// The marks of [`AuthResults`]. Bits 6 and 7 are always 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Marks(pub u8);

impl Marks {
    /// Set by the caller: SPF passed and is aligned.
    pub const SPF_ALIGNED: Self = Self(0x01);
    /// Set by the caller: a DKIM signature passed and is aligned.
    pub const DKIM_ALIGNED: Self = Self(0x02);
    /// Signatures were left out.
    pub const DKIM_LEFT_OUT: Self = Self(0x04);
    /// `spf_domain` was too long and is empty.
    pub const SPF_DOMAIN: Self = Self(0x08);
    /// `from_domain` was too long and is empty.
    pub const FROM_DOMAIN: Self = Self(0x10);
    /// The domain of a signature that stayed was too long and is empty.
    pub const DKIM_DOMAIN: Self = Self(0x20);
}

/// Why a plaintext is refused. It never says which rule or where, and holds nothing of the content (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaintextError {
    /// Longer than [`LARGEST_PLAINTEXT`], or than the budget. Nothing was read.
    OverBudget,
    /// Not the one form of a valid plaintext.
    Malformed,
    /// [`Plaintext::write`] only: the buffer is shorter than [`Plaintext::size`].
    NoRoom,
}

impl fmt::Display for PlaintextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OverBudget => "the plaintext is longer than the budget allows",
            Self::Malformed => "the plaintext is malformed",
            Self::NoRoom => "the buffer is too short for the plaintext",
        })
    }
}

impl std::error::Error for PlaintextError {}

/// Shows the name of the type and no field: they hold content (INV-7).
macro_rules! debug_without_fields {
    ($($name:ident)*) => {$(
        impl fmt::Debug for $name<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    )*};
}

debug_without_fields!(Plaintext Address Attachment AuthResults Signature);

impl<'a> Plaintext<'a> {
    /// Brings every field to its limit and sets the bits of what that changed. It never clears a bit that the
    /// caller set. Content is not judged: a wrong number or length of `ip_net` stays, for `write` to refuse.
    #[must_use]
    pub fn fit(mut self) -> Self {
        let cut = &mut self.cut.0;
        mark(cut, Cut::FROM.0, fit_addresses(&mut self.from, FROM));
        mark(cut, Cut::TO.0, fit_addresses(&mut self.to, TO));
        mark(cut, Cut::CC.0, fit_addresses(&mut self.cc, CC));
        mark(cut, Cut::SUBJECT.0, shorten(&mut self.subject, SUBJECT));
        mark(cut, Cut::IDS.0, empty(&mut self.message_id, MESSAGE_ID));

        let dropped = drop_long(&mut self.in_reply_to, MESSAGE_ID);
        let left_out = keep_first(&mut self.in_reply_to, IN_REPLY_TO);
        mark(cut, Cut::IDS.0, dropped || left_out);

        let dropped = drop_long(&mut self.references, MESSAGE_ID);
        // The first is the root of the thread, and the last ones are the newest.
        let left_out = self.references.len().saturating_sub(REFERENCES);
        if left_out > 0 {
            self.references.drain(1..=left_out);
        }
        mark(cut, Cut::IDS.0, dropped || left_out > 0);

        if let Some((end, _)) = self.snippet.char_indices().nth(SNIPPET) {
            self.snippet = &self.snippet[..end];
        }

        let mut changed = keep_first(&mut self.attachments, ATTACHMENTS);
        for attachment in &mut self.attachments {
            if let Some(name) = &mut attachment.name {
                changed |= shorten(name, FILE_NAME);
            }
            changed |= empty(&mut attachment.mime, MIME);
        }
        mark(cut, Cut::ATTACHMENTS.0, changed);

        if let Some(results) = &mut self.auth_summary {
            results.fit();
        }
        mark(cut, Cut::MAIL_FROM.0, empty(&mut self.mail_from, ADDRESS));

        let dropped = drop_long(&mut self.rcpt_to, ADDRESS);
        let left_out = keep_first(&mut self.rcpt_to, RCPT_TO);
        mark(cut, Cut::RCPT_TO.0, dropped || left_out);
        self
    }

    /// How many bytes [`Self::write`] needs.
    ///
    /// # Errors
    ///
    /// [`PlaintextError::Malformed`] for a value that [`Self::read`] would refuse.
    pub fn size(&self) -> Result<usize, PlaintextError> {
        self.wire().map(|(_, size)| size)
    }

    /// The checked values as they are written, and the length of their bytes.
    fn wire(&self) -> Result<(Wire<'a>, usize), PlaintextError> {
        if !(self.counts_are_valid() && self.values_are_valid()) {
            return Err(PlaintextError::Malformed);
        }
        let wire = Wire::from(self);
        let size = postcard::serialize_with_flavor(&wire, Size::default())
            .map_err(|_| PlaintextError::Malformed)?;
        Ok((wire, size))
    }

    /// Puts the bytes at the start of `out` and says how many they are. The caller owns `out` and wipes it; one
    /// of [`LARGEST_PLAINTEXT`] bytes is always enough. No value is cut here: that is [`Self::fit`].
    ///
    /// # Errors
    ///
    /// Those of [`Self::size`], and [`PlaintextError::NoRoom`]. Nothing is written then.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, PlaintextError> {
        let (wire, size) = self.wire()?;
        let out = out.get_mut(..size).ok_or(PlaintextError::NoRoom)?;
        postcard::to_slice(&wire, out).map_err(|_| PlaintextError::Malformed)?;
        Ok(size)
    }

    /// Reads a whole plaintext, whose text stays in `input`. Its length comes out of `budget`, also when it is
    /// then refused as malformed. That is a second charge beside that of [`crate::open`], for a second copy.
    ///
    /// What it holds beside the input is at most 144 items of lists: below 72,000 bytes together.
    ///
    /// # Errors
    ///
    /// [`PlaintextError::OverBudget`], which takes nothing from `budget`, and [`PlaintextError::Malformed`].
    pub fn read(input: &'a [u8], budget: &mut Budget) -> Result<Self, PlaintextError> {
        if input.len() > LARGEST_PLAINTEXT {
            return Err(PlaintextError::OverBudget);
        }
        budget.bytes = budget
            .bytes
            .checked_sub(input.len())
            .ok_or(PlaintextError::OverBudget)?;
        let wire: Wire = postcard::from_bytes(input).map_err(|_| PlaintextError::Malformed)?;
        // Encoding again finds a longer form of a number and bytes left over (SCR-036, decision 7).
        let one_form = postcard::serialize_with_flavor(&wire, SameAs(input)).is_ok();
        let plaintext = Self::from(wire);
        if one_form && plaintext.values_are_valid() {
            Ok(plaintext)
        } else {
            Err(PlaintextError::Malformed)
        }
    }

    /// For the writer. The reader has held each count against its limit in [`list`], before the first item.
    fn counts_are_valid(&self) -> bool {
        self.from.len() <= FROM
            && self.to.len() <= TO
            && self.cc.len() <= CC
            && self.in_reply_to.len() <= IN_REPLY_TO
            && self.references.len() <= REFERENCES
            && self.attachments.len() <= ATTACHMENTS
            && self.rcpt_to.len() <= RCPT_TO
            && self
                .auth_summary
                .as_ref()
                .is_none_or(|results| results.dkim.len() <= DKIM)
    }

    /// Every rule but the counts, for the reader and the writer.
    fn values_are_valid(&self) -> bool {
        let addresses = [&self.from, &self.to, &self.cc];
        let mut ids = self.in_reply_to.iter().chain(&self.references);
        addresses
            .into_iter()
            .flatten()
            .all(|address| address.name.len() <= PERSON && address.addr.len() <= ADDRESS)
            && self.subject.len() <= SUBJECT
            && self.message_id.len() <= MESSAGE_ID
            && ids.all(|id| id.len() <= MESSAGE_ID)
            && self.snippet.chars().nth(SNIPPET).is_none()
            && self.attachments.iter().all(|attachment| {
                attachment.name.is_none_or(|name| name.len() <= FILE_NAME)
                    && attachment.mime.len() <= MIME
            })
            && self
                .auth_summary
                .as_ref()
                .is_none_or(AuthResults::values_are_valid)
            && self.mail_from.len() <= ADDRESS
            && self.rcpt_to.iter().all(|address| address.len() <= ADDRESS)
            && matches!(self.ip_net.len(), 0 | 3 | 8)
    }
}

impl AuthResults<'_> {
    fn fit(&mut self) {
        let marks = &mut self.marks.0;
        let long = empty(&mut self.spf_domain, DOMAIN);
        mark(marks, Marks::SPF_DOMAIN.0, long);
        let long = empty(&mut self.from_domain, DOMAIN);
        mark(marks, Marks::FROM_DOMAIN.0, long);
        // A stable sort: each group keeps its order.
        self.dkim
            .sort_by_key(|signature| signature.result != CheckResult::PASS);
        let left_out = keep_first(&mut self.dkim, DKIM);
        mark(marks, Marks::DKIM_LEFT_OUT.0, left_out);
        // Only now, so that a signature that was left out sets no bit of its own (T05, OP-23).
        for signature in &mut self.dkim {
            let long = empty(&mut signature.domain, DOMAIN);
            mark(marks, Marks::DKIM_DOMAIN.0, long);
        }
    }

    /// The one place that knows which numbers a field takes.
    fn values_are_valid(&self) -> bool {
        matches!(self.spf.0, 0..=7)
            && self.spf_domain.len() <= DOMAIN
            && self.dkim.iter().all(|signature| {
                matches!(signature.result.0, 1..=3 | 5..=7) && signature.domain.len() <= DOMAIN
            })
            && matches!(self.arc.0, 0 | 2 | 3 | 7)
            && matches!(self.dmarc.0, 0 | 2 | 3 | 5..=8)
            && self.from_domain.len() <= DOMAIN
            && self.marks.0 < 0x40
            && matches!(self.policy.0, 0..=3)
    }
}

/// The first 3 bytes of an IPv4 address or the first 8 of an IPv6 one, put into `room` and lent from there.
/// An IPv4 address inside an IPv6 one (`::ffff:0:0/96`) counts as IPv4.
pub fn ip_net(address: IpAddr, room: &mut [u8; 8]) -> &[u8] {
    let length = match address.to_canonical() {
        IpAddr::V4(address) => {
            let [a, b, c, _] = address.octets();
            room[..3].copy_from_slice(&[a, b, c]);
            3
        }
        IpAddr::V6(address) => {
            room.copy_from_slice(&address.octets()[..8]);
            8
        }
    };
    &room[..length]
}

fn mark(bits: &mut u8, bit: u8, changed: bool) {
    if changed {
        *bits |= bit;
    }
}

/// For text that a person reads: the longest beginning that fits and ends with a character.
fn shorten(text: &mut &str, longest: usize) -> bool {
    let long = text.len() > longest;
    *text = &text[..text.floor_char_boundary(longest)];
    long
}

/// For what names something: a part of it would name something else.
fn empty(text: &mut &str, longest: usize) -> bool {
    let long = text.len() > longest;
    if long {
        *text = "";
    }
    long
}

fn keep_first<T>(items: &mut Vec<T>, limit: usize) -> bool {
    let long = items.len() > limit;
    items.truncate(limit);
    long
}

fn drop_long(items: &mut Vec<&str>, longest: usize) -> bool {
    let before = items.len();
    items.retain(|item| item.len() <= longest);
    items.len() < before
}

fn fit_addresses(addresses: &mut Vec<Address<'_>>, limit: usize) -> bool {
    let mut changed = keep_first(addresses, limit);
    for address in addresses {
        changed |= shorten(&mut address.name, PERSON);
        changed |= empty(&mut address.addr, ADDRESS);
    }
    changed
}

/// The one place with the order of the bytes. The public types have no `serde`, so that another crate cannot read
/// or write a plaintext past [`Plaintext::read`] and [`Plaintext::write`]. It copies references and no text.
#[derive(Serialize, Deserialize)]
struct Wire<'a> {
    #[serde(borrow, deserialize_with = "list::<_, _, FROM>")]
    from: Vec<WireAddress<'a>>,
    #[serde(borrow, deserialize_with = "list::<_, _, TO>")]
    to: Vec<WireAddress<'a>>,
    #[serde(borrow, deserialize_with = "list::<_, _, CC>")]
    cc: Vec<WireAddress<'a>>,
    subject: &'a str,
    date: Option<u64>,
    message_id: &'a str,
    #[serde(borrow, deserialize_with = "list::<_, _, IN_REPLY_TO>")]
    in_reply_to: Vec<&'a str>,
    #[serde(borrow, deserialize_with = "list::<_, _, REFERENCES>")]
    references: Vec<&'a str>,
    snippet: &'a str,
    #[serde(borrow, deserialize_with = "list::<_, _, ATTACHMENTS>")]
    attachments: Vec<WireAttachment<'a>>,
    #[serde(borrow)]
    auth_summary: Option<WireResults<'a>>,
    spam_score: Option<u32>,
    mail_from: &'a str,
    #[serde(borrow, deserialize_with = "list::<_, _, RCPT_TO>")]
    rcpt_to: Vec<&'a str>,
    ip_net: &'a [u8],
    content_sha256: [u8; 32],
    cut: u8,
}

/// `name`, `addr`.
type WireAddress<'a> = (&'a str, &'a str);
/// `name`, `mime`, `size`.
type WireAttachment<'a> = (Option<&'a str>, &'a str, u32);
/// `result`, `domain`.
type WireSignature<'a> = (u8, &'a str);

#[derive(Serialize, Deserialize)]
struct WireResults<'a> {
    spf: u8,
    spf_domain: &'a str,
    #[serde(borrow, deserialize_with = "list::<_, _, DKIM>")]
    dkim: Vec<WireSignature<'a>>,
    arc: u8,
    dmarc: u8,
    from_domain: &'a str,
    marks: u8,
    policy: u8,
}

impl<'a> From<&Plaintext<'a>> for Wire<'a> {
    fn from(plaintext: &Plaintext<'a>) -> Self {
        let addresses = |list: &[Address<'a>]| list.iter().map(|a| (a.name, a.addr)).collect();
        let attachments = plaintext.attachments.iter();
        Self {
            from: addresses(&plaintext.from),
            to: addresses(&plaintext.to),
            cc: addresses(&plaintext.cc),
            subject: plaintext.subject,
            date: plaintext.date,
            message_id: plaintext.message_id,
            in_reply_to: plaintext.in_reply_to.clone(),
            references: plaintext.references.clone(),
            snippet: plaintext.snippet,
            attachments: attachments.map(|a| (a.name, a.mime, a.size)).collect(),
            auth_summary: plaintext.auth_summary.as_ref().map(WireResults::from),
            spam_score: plaintext.spam_score,
            mail_from: plaintext.mail_from,
            rcpt_to: plaintext.rcpt_to.clone(),
            ip_net: plaintext.ip_net,
            content_sha256: plaintext.content_sha256,
            cut: plaintext.cut.0,
        }
    }
}

impl<'a> From<&AuthResults<'a>> for WireResults<'a> {
    fn from(results: &AuthResults<'a>) -> Self {
        let dkim = results.dkim.iter();
        Self {
            spf: results.spf.0,
            spf_domain: results.spf_domain,
            dkim: dkim.map(|one| (one.result.0, one.domain)).collect(),
            arc: results.arc.0,
            dmarc: results.dmarc.0,
            from_domain: results.from_domain,
            marks: results.marks.0,
            policy: results.policy.0,
        }
    }
}

impl<'a> From<Wire<'a>> for Plaintext<'a> {
    fn from(wire: Wire<'a>) -> Self {
        let addresses = |list: Vec<WireAddress<'a>>| {
            let list = list.into_iter();
            list.map(|(name, addr)| Address { name, addr }).collect()
        };
        let attachments = wire.attachments.into_iter();
        Self {
            from: addresses(wire.from),
            to: addresses(wire.to),
            cc: addresses(wire.cc),
            subject: wire.subject,
            date: wire.date,
            message_id: wire.message_id,
            in_reply_to: wire.in_reply_to,
            references: wire.references,
            snippet: wire.snippet,
            attachments: attachments
                .map(|(name, mime, size)| Attachment { name, mime, size })
                .collect(),
            auth_summary: wire.auth_summary.map(AuthResults::from),
            spam_score: wire.spam_score,
            mail_from: wire.mail_from,
            rcpt_to: wire.rcpt_to,
            ip_net: wire.ip_net,
            content_sha256: wire.content_sha256,
            cut: Cut(wire.cut),
        }
    }
}

impl<'a> From<WireResults<'a>> for AuthResults<'a> {
    fn from(wire: WireResults<'a>) -> Self {
        let signature = |(result, domain)| Signature {
            result: CheckResult(result),
            domain,
        };
        Self {
            spf: CheckResult(wire.spf),
            spf_domain: wire.spf_domain,
            dkim: wire.dkim.into_iter().map(signature).collect(),
            arc: CheckResult(wire.arc),
            dmarc: CheckResult(wire.dmarc),
            from_domain: wire.from_domain,
            marks: Marks(wire.marks),
            policy: Policy(wire.policy),
        }
    }
}

/// Takes the bytes of a second encoding and compares them with those that are left of the input. It keeps none.
struct SameAs<'a>(&'a [u8]);

impl Flavor for SameAs<'_> {
    type Output = ();

    fn try_push(&mut self, byte: u8) -> postcard::Result<()> {
        self.try_extend(&[byte])
    }

    fn try_extend(&mut self, bytes: &[u8]) -> postcard::Result<()> {
        self.0 = self
            .0
            .strip_prefix(bytes)
            .ok_or(postcard::Error::SerializeBufferFull)?;
        Ok(())
    }

    fn finalize(self) -> postcard::Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(postcard::Error::SerializeBufferFull)
        }
    }
}

/// Reads any of the eight lists, of at most `LIMIT` items.
fn list<'de, D, T, const LIMIT: usize>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    deserializer.deserialize_seq(List::<T, LIMIT>(PhantomData))
}

struct List<T, const LIMIT: usize>(PhantomData<T>);

impl<'de, T: Deserialize<'de>, const LIMIT: usize> Visitor<'de> for List<T, LIMIT> {
    type Value = Vec<T>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list within its limit")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Self::Value, A::Error> {
        let refused = || A::Error::custom("a list outside its limit");
        let count = room(items.size_hint(), LIMIT).ok_or_else(refused)?;
        let mut list = Vec::with_capacity(count);
        for _ in 0..count {
            list.push(items.next_element()?.ok_or_else(refused)?);
        }
        Ok(list)
    }
}

/// How many places to reserve for a list: the announced count, if it is within the limit. A list without an
/// announced count is refused too (SCR-036, decision 13).
fn room(announced: Option<usize>, limit: usize) -> Option<usize> {
    announced.filter(|count| *count <= limit)
}
