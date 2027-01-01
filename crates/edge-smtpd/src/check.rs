//! The check on a staged message (SCR-107, R5, steps 5 to 8; card T12c4c): one message at a time in the whole process is
//! read back, checked by the guard and the classifier, and dropped again. Nothing is logged here and no reply is chosen.
//! **For disposable test keys only. Not reviewed by a cryptographer.**

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use inkfold_classify::{Budget as ClassifierBudget, JunkThreshold, Outcome, Reason, Verdict};
use inkfold_mime_guard::{Budget, FileName, Leaf, Limits, Refusal, Structure};
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::time::{Instant, timeout_at};
use zeroize::Zeroizing;

use crate::authentication::Authentication;
use crate::classifier::classify;
use crate::mime::{Refused, guard};
use crate::staging::Staged;

/// From the end of the data to the check slot (SCR-107, R7). A starting value.
const SLOT_WAIT: Duration = Duration::from_secs(120);

/// One more than the envelope takes, so that `Plaintext::fit` still shortens the list and sets its bit.
pub const ATTACHMENTS_KEPT: usize = 33;

/// The one check slot of the process (SCR-107, R5, step 5). It serves in the order of asking.
#[derive(Clone)]
pub struct CheckSlot(Arc<Semaphore>);

impl CheckSlot {
    pub fn new() -> Self {
        Self(Arc::new(Semaphore::new(1)))
    }

    /// Waits for the slot. `None` cannot happen: the semaphore is never closed.
    pub(crate) async fn take(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.0).acquire_owned().await.ok()
    }
}

/// Where the message goes. A rejection cannot be said here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mailbox {
    Inbox,
    Junk,
}

/// What leaves the slot (step 8).
#[derive(Clone, PartialEq, Eq)]
pub struct Checked {
    /// SHA-256 of the whole message as received, dot-unstuffed (SCR-004, P7 and P9).
    pub content_sha256: [u8; 32],
    /// The verdict at `JunkThreshold::DEFAULT`.
    pub mailbox: Mailbox,
    pub spam_score: u32,
    /// At most [`ATTACHMENTS_KEPT`], in the order of the message.
    pub attachments: Vec<Attached>,
}

/// Shows no name, type, size or hash (INV-7).
impl fmt::Debug for Checked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Checked")
            .field("mailbox", &self.mailbox)
            .field("spam_score", &self.spam_score)
            .finish_non_exhaustive()
    }
}

/// An attachment of the envelope, owned (SCR-004, P3). No text is shortened here.
#[derive(Clone, PartialEq, Eq)]
pub struct Attached {
    /// `None`: the guard cannot tell. Empty: there is none.
    pub name: Option<String>,
    pub mime: String,
    /// The length as received, before any transfer encoding is removed.
    pub size: u32,
}

/// Shows nothing of the part (INV-7).
impl fmt::Debug for Attached {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Attached(..)")
    }
}

/// Why the message is not accepted (SCR-107, R8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotAccepted {
    /// `554 5.6.0`. A limit of the guard is broken.
    Limit,
    /// `554 5.6.0`, counted apart: the fault may be ours.
    Unreadable,
    /// `550 5.7.1`.
    Attachment,
    /// `550 5.7.1`.
    Score,
    /// `451 4.3.0`, with the constant name of the cause, for the log.
    Ours(&'static str),
}

/// The three things that a test replaces.
#[derive(Clone, Copy)]
pub(crate) struct Seams {
    /// The message's buffer with that capacity, reserved with a call that can fail.
    pub buffer: fn(usize) -> Option<Zeroizing<Vec<u8>>>,
    /// Asks for that many bytes and has given them back when it returns.
    pub probe: fn(u64) -> bool,
    /// Runs the work on a new thread.
    pub spawn: fn(Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
}

impl Seams {
    pub(crate) const REAL: Self = Self {
        buffer,
        probe,
        spawn,
    };
}

fn buffer(length: usize) -> Option<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    bytes.try_reserve_exact(length).ok()?;
    Some(bytes)
}

fn probe(bytes: u64) -> bool {
    let mut room = Vec::<u8>::new();
    let given = usize::try_from(bytes).is_ok_and(|bytes| room.try_reserve_exact(bytes).is_ok());
    // Without this the compiler may leave out an allocation that nothing reads, and with it the refusal.
    std::hint::black_box(&room);
    given
}

fn spawn(work: Box<dyn FnOnce() + Send>) -> std::io::Result<()> {
    std::thread::Builder::new().spawn(work).map(drop)
}

/// The message and the permit. Rust drops fields in the order of their declaration, so the buffer is wiped before the
/// slot is free, also in a panic and in a dropped future.
pub(crate) struct Held<M, P> {
    pub message: M,
    #[expect(dead_code, reason = "held only for its drop")]
    pub permit: P,
}

/// Checks one staged message, once the slot is free.
///
/// # Errors
/// [`NotAccepted`]. It holds no message data (INV-7).
pub async fn check(
    slot: &CheckSlot,
    staged: &mut Staged<'_>,
    authentication: &Authentication,
    points: fn(Reason) -> u32,
    end_of_data: Instant,
) -> Result<Checked, NotAccepted> {
    check_with(
        Seams::REAL,
        slot,
        staged,
        authentication,
        points,
        end_of_data,
    )
    .await
}

async fn check_with(
    seams: Seams,
    slot: &CheckSlot,
    staged: &mut Staged<'_>,
    authentication: &Authentication,
    points: fn(Reason) -> u32,
    end_of_data: Instant,
) -> Result<Checked, NotAccepted> {
    let until = end_of_data + SLOT_WAIT;
    let late = NotAccepted::Ours("slot wait");
    // `timeout_at` asks the slot before it looks at the time, so it would take a free one after the time.
    if Instant::now() >= until {
        return Err(late);
    }
    let Ok(Some(permit)) = timeout_at(until, slot.take()).await else {
        return Err(late);
    };

    let no_buffer = NotAccepted::Ours("buffer");
    let length = usize::try_from(staged.length()).map_err(|_| no_buffer)?;
    let message = (seams.buffer)(length).ok_or(no_buffer)?;
    let mut held = Held { message, permit };
    read_whole(staged, &mut held.message, length).await?;

    judge(
        held,
        authentication.clone(),
        points,
        seams.probe,
        seams.spawn,
    )
    .await
}

/// Step 6: the whole message into `into`, which has room for `length` bytes and does not grow. It returns only after
/// the final tag was right.
async fn read_whole(
    staged: &mut Staged<'_>,
    into: &mut Vec<u8>,
    length: usize,
) -> Result<(), NotAccepted> {
    let failed = NotAccepted::Ours("read back");
    into.resize(length, 0);
    let mut filled = 0;
    loop {
        let rest = into.get_mut(filled..).unwrap_or_default();
        match staged.read_back(rest).await {
            // Nothing taken: there is more than the length. Another call would give the same without end.
            Ok(Some(0)) | Err(_) => return Err(failed),
            Ok(Some(count)) => filled += count,
            Ok(None) if filled == length => return Ok(()),
            Ok(None) => return Err(failed),
        }
    }
}

/// Steps 6 (behind the read) and 7, on a thread of its own. A dropped future does not stop it: the slot is free when the
/// thread has dropped the message.
pub(crate) async fn judge(
    held: Held<Zeroizing<Vec<u8>>, OwnedSemaphorePermit>,
    authentication: Authentication,
    points: fn(Reason) -> u32,
    probe: fn(u64) -> bool,
    spawn: fn(Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
) -> Result<Checked, NotAccepted> {
    let thread = NotAccepted::Ours("thread");
    let (send, answer) = oneshot::channel();
    spawn(Box::new(move || {
        let checked = examine(&held.message, &authentication, points, probe);
        drop(held);
        // Nobody may be waiting any more.
        send.send(checked).ok();
    }))
    .map_err(|_| thread)?;
    answer.await.unwrap_or(Err(thread))
}

/// Step 7.
fn examine(
    message: &[u8],
    authentication: &Authentication,
    points: fn(Reason) -> u32,
    probe: fn(u64) -> bool,
) -> Result<Checked, NotAccepted> {
    let limits = Limits {
        message_bytes: message.len(),
        ..Limits::default()
    };
    let mut budget = Budget::for_limits(&limits);
    // Only a probe (SCR-107, R5): the guard's own allocations cannot be made to fail.
    if !probe(budget.given().bytes) {
        return Err(NotAccepted::Ours("probe"));
    }
    let content_sha256 = Sha256::digest(message).into();
    let structure = guard(message, &limits, &mut budget).map_err(sorted)?;
    let classified = classify(
        authentication,
        &structure,
        &[],
        points,
        classifier_budget(&limits),
        &[JunkThreshold::DEFAULT],
    );
    let mailbox = decide(&classified.outcome, classified.verdicts.first().copied())?;
    Ok(Checked {
        content_sha256,
        mailbox,
        spam_score: saturated(classified.outcome.score),
        attachments: attachments(&structure),
    })
}

fn sorted(refused: Refused) -> NotAccepted {
    match refused {
        Refused::Message(Refusal::StructureUnreadable) => NotAccepted::Unreadable,
        Refused::Message(_) => NotAccepted::Limit,
        Refused::Ours(_) => NotAccepted::Ours("guard"),
    }
}

/// So that nothing is cut (`plan/status/T12b3.md`): no block list, at most 17 signatures, and every leaf with its name.
fn classifier_budget(limits: &Limits) -> ClassifierBudget {
    let signatures = 17;
    ClassifierBudget {
        block_lists: 0,
        signatures,
        leaves: limits.parts,
        steps: signatures + limits.parts * (1 + limits.name_bytes),
    }
}

/// The order of R8 behind the guard: the attachment, then the score.
fn decide(outcome: &Outcome, verdict: Option<Verdict>) -> Result<Mailbox, NotAccepted> {
    if outcome.blocked_attachment {
        return Err(NotAccepted::Attachment);
    }
    // `blocked_attachment: false` then means "not known".
    if outcome.cut {
        return Err(NotAccepted::Ours("cut"));
    }
    match verdict {
        Some(Verdict::Reject) => Err(NotAccepted::Score),
        Some(Verdict::Inbox) => Ok(Mailbox::Inbox),
        Some(Verdict::Junk) => Ok(Mailbox::Junk),
        None => Err(NotAccepted::Ours("no verdict")),
    }
}

fn saturated(score: u64) -> u32 {
    u32::try_from(score).unwrap_or(u32::MAX)
}

fn attachments(structure: &Structure) -> Vec<Attached> {
    let listed = structure.leaves.iter().filter_map(attached);
    listed.take(ATTACHMENTS_KEPT).collect()
}

/// SCR-004, P3. A part without a content type counts as `text/plain`, also inside a digest: a leaf does not say what
/// encloses it.
fn attached(leaf: &Leaf) -> Option<Attached> {
    let (part, opened) = match leaf {
        Leaf::Content(part) => (part, true),
        Leaf::EncodedMessage(part) | Leaf::UnopenedMultipart(part) => (part, false),
    };
    let content_type = part.content_type.as_deref();
    let text = matches!(content_type, None | Some(b"text/plain" | b"text/html"));
    if opened && text && part.file_name == FileName::Absent {
        return None;
    }
    Some(Attached {
        name: match &part.file_name {
            FileName::Undetermined => None,
            FileName::Absent => Some(String::new()),
            FileName::Named(name) => Some(printable(name)),
        },
        mime: content_type.map_or_else(String::new, printable),
        size: u32::try_from(part.bytes).unwrap_or(u32::MAX),
    })
}

/// A stop-gap (writer's, card T12c4c): control characters become a space here until the card of the header fields
/// (SCR-004, O8) exists, which has this duty.
fn printable(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let plain = text.chars().map(|c| if c.is_control() { ' ' } else { c });
    plain.collect()
}

#[cfg(test)]
mod tests;
