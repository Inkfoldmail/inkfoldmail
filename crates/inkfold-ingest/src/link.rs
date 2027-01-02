//! One link after its `Welcome` (card T17b3; SCR-054, SCR-055, SCR-085): the edge's frames in, the answers, `Pong`
//! and the vault's own frames (card T17e1) out. **An `Ack` lets the edge delete its only copy of a record.** [`Talk::acknowledge`] is the one place that queues
//! one.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::{pending, poll_fn};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use inkfold_evp::{
    Ack, Arriving, AuditHead, Budget, Deliver, Directory, EdgeToVault, FrameError, IN_FLIGHT, Key,
    KeyBundle, LARGEST_DIRECTORY, LARGEST_FRAME, Nack, OutCode, OutDone, Submit, SubmitPiece, Uuid,
    VaultToEdge,
};
use inkfold_wire::{AccountId, SubmissionId};
use tokio::io::{self, AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::select;
use tokio::sync::watch;
use tokio::time::{Instant, sleep_until};
use zeroize::Zeroizing;

use crate::{Begun, Outcome, Parts, Take, Why, Work};

/// The read buffer.
const READ: usize = 4096;

/// How long all four places may be taken before the operator hears of it: the time of the edge's `NO_ANSWER`.
const NO_PLACE: Duration = Duration::from_secs(3600);

/// How long a frame of the vault's own may take, from its question to the end of its flush (card T17e1, deliverable 4).
/// A `Directory` has no such limit: it ends only as any write does, by being stuck (card T17d1).
const OWN_FRAME: Duration = Duration::from_secs(5);

/// The bytes of the largest `Directory` frame: 4 of length, the type, 3 of the count, and `signed`.
const DIRECTORY_ROOM: usize = 4 + 1 + 3 + LARGEST_DIRECTORY;

/// Who gets the frames that are no mail. Neither call may block: the link stands still until it returns.
pub trait Port: Sync {
    /// The `signed` of a `SubmissionKey`, which nobody has checked.
    fn submission_key(&self, signed: &[u8]);
    fn audit_head(&self, head: AuditHead);
}

/// One offer of the vault's own, either a frame or the adjacent pair of SCR-215.
pub enum OwnFrame {
    /// One authorized, adjacent `DeviceList` and `KeyBundle` flight (SCR-215).
    DevicePair { list: Vec<u8>, bundle: Vec<u8> },
    /// The `signed` of a `KeyBundle`.
    KeyBundle(Vec<u8>),
    /// The `signed` of a `Directory`. **`dir_key` is in it** (SCR-088).
    Directory(Zeroizing<Vec<u8>>),
    Submit {
        id: SubmissionId,
        account: AccountId,
        key_id: [u8; 32],
        size: u32,
        ask: u64,
    },
    /// A `SubmitPiece`: 1 to 65,536 bytes.
    Piece(Vec<u8>),
    /// A `SubmitStop`.
    Stop,
    /// An `OutDone`.
    Done {
        id: SubmissionId,
        account: AccountId,
    },
}

/// A frame of the edge about outgoing mail.
pub enum OutSaid {
    /// An `OutStore`.
    Store { store: [u8; 16], accepted: u64 },
    /// An `OutStatus`.
    Status {
        id: SubmissionId,
        account: AccountId,
        code: OutSaidCode,
    },
}

/// The code of an [`OutSaid::Status`], as [`OutCode`] has it. The number of a refusal is not passed on.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OutSaidCode {
    Send(u64),
    Later(u64),
    NotYet(u64),
    Accepted(u64),
    Delivered,
    Undelivered,
    KeyExpired,
    Lost,
    Refused,
}

/// What the vault has to say of its own accord on one link (card T17e1). It is dropped with its link, so nothing meant for
/// an older link can go out on a newer one. **Nothing here may block:** the link stands still until it returns.
pub trait OwnLink: Send + Sync {
    /// Ends when there is something to say, and waits as long as there is nothing. It asks nobody whether it may go.
    /// After a `None` of [`Self::ask`] it must wait until something has changed: one that ends again at once keeps the
    /// task busy.
    fn ready(&self) -> impl Future<Output = ()> + Send;
    /// The last question, and on a yes an offer. `None` sends nothing. One yes applies only to this call.
    /// A single 5 s deadline covers the whole offer through its final flush. A `Directory` retains its existing
    /// exception. Dropping the question loses nothing and the loop asks again. If a subsequent call follows
    /// without [`Self::written`], the previous offer did not finish.
    fn ask(&self) -> impl Future<Output = Option<OwnFrame>> + Send;
    /// The whole offer from the most recent [`Self::ask`] has been written and flushed.
    fn written(&self);
    /// A frame of outgoing mail from the edge, in the order of arrival. **Must not block.** It is called during a
    /// migration too. The holder keeps at most 128 statuses of a link and drops and counts the rest (R-7); the link
    /// stays. `false` ends the link, for a status too: the holder answers it only for a `Store` that it has no room
    /// for.
    #[must_use]
    fn heard(&self, said: OutSaid) -> bool;

    /// The link reached a terminal result, before any remaining answers are drained.
    /// The owner is still dropped on cancellation or replacement.
    fn ended(&self) {}
}

/// What the operator may have to hear of. The caller limits the lines that it logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// A record gets a `Nack`.
    Refused(Why),
    /// All places of this edge key have been taken for an hour. **The vault's only sign that its disk hangs and that no
    /// mail from this edge arrives.** Told once, and again only after a place was free.
    NoPlace,
    /// What [`OwnLink::ask`] gave makes no frame, so nothing was written.
    OwnUnsendable,
}

/// The times of a link. The caller passes them; `inkfold-evp` has the constants.
#[derive(Clone, Copy)]
pub struct Times {
    /// How long the link may be silent, or stuck.
    pub silent: Duration,
    /// How long a frame may take, and the next frame of an unfinished record.
    pub frame: Duration,
}

/// Why a link ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// The edge closed the connection, or it broke.
    Closed,
    Refused(FrameError),
    /// The link is past its `Hello`, so this is a second one.
    SecondHello,
    /// The rest of a frame, or the next frame of a record, was not there in time.
    Stalled,
    /// No byte arrived for the silent time.
    Silent,
    /// Bytes waited to be written for the silent time, and the connection took none.
    Stuck,
    /// So that the edge sends again what had no answer (SCR-043, sentence 9).
    MigrationOver,
    /// A frame of the vault's own, other than a `Directory`, was not written within 5 seconds of its question (card
    /// T17e1).
    OwnLate,
    /// The sender could not take one more `OutStore` (card T25c1). Two are never joined.
    TooManyStores,
}

/// Serves one link until it ends, and closes it. Dropping the future ends the link too. In both cases a call into the
/// store goes on if its record is whole, and its answer is never sent on another link.
///
/// While `migration` is true nothing is stored and no `Deliver` gets an answer. If its sender is gone, the last value
/// stays. `notice` must not block.
///
/// **The caller must not write to the stream afterwards, its shutdown included:** a frame of the vault's own may be half
/// written, and `serve` does not say. [`crate::Links`] shuts a stream down only when it may.
#[expect(
    clippy::too_many_arguments,
    reason = "the parts that a link is made of"
)]
pub async fn serve<T: Take>(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send,
    work: &Arc<Work>,
    take: &Arc<T>,
    port: &impl Port,
    own: &impl OwnLink,
    notice: &(impl Fn(Notice) + Sync),
    migration: watch::Receiver<bool>,
    times: Times,
) -> End {
    run_link(stream, work, take, port, own, notice, migration, times)
        .await
        .0
}

/// [`serve`], and whether it left a frame of the vault's own half written. Then nothing may be written any more, the
/// shutdown of a TLS stream included, which would send what it still holds of the frame.
#[expect(clippy::too_many_arguments, reason = "those of `serve`")]
pub(crate) async fn run_link<T: Take>(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send,
    work: &Arc<Work>,
    take: &Arc<T>,
    port: &impl Port,
    own: &impl OwnLink,
    notice: &(impl Fn(Notice) + Sync),
    migration: watch::Receiver<bool>,
    times: Times,
) -> (End, bool) {
    let (input, output) = io::split(stream);
    let mut talk = Talk {
        output,
        work,
        notice,
        migration,
        silent: times.silent,
        start: Instant::now(),
        frame: Buffer::default(),
        taken: 0,
        answered: 0,
        waiting: None,
        records: Vec::with_capacity(IN_FLIGHT),
        answers: VecDeque::with_capacity(IN_FLIGHT),
        unanswered: 0,
        pong_owed: false,
        withheld: false,
        closing: false,
        no_place_at: None,
        own,
        question: None,
        limit: None,
    };
    let Err(end) = listen(input, &mut talk, take, port, times).await;
    own.ended();
    if matches!(end, End::Refused(_) | End::SecondHello) {
        talk.close().await;
    }
    (end, talk.limit.is_some_and(|limit| limit.offered))
}

/// The reading half. It waits for bytes and for the hand-over of a piece, never for an outcome, and `talk` goes on
/// meanwhile.
async fn listen<T: Take, W: AsyncWrite + Unpin, N: Fn(Notice), O: OwnLink>(
    mut input: impl AsyncRead + Unpin,
    talk: &mut Talk<'_, W, N, O>,
    take: &Arc<T>,
    port: &impl Port,
    times: Times,
) -> Result<Infallible, End> {
    let mut arriving = Arriving::new();
    let mut buffer = vec![0; READ];
    // The record that is arriving, unless its pieces are dropped.
    let mut parts: Option<Parts> = None;
    // When the last byte arrived.
    let mut heard = talk.now();
    // What is late, by its `owed_at`, and when that was first seen. What has already arrived is still read then.
    let mut late: Option<(Duration, Duration)> = None;
    loop {
        if talk.withheld {
            // Its call, if it runs, reads an error now and not only when the edge goes on.
            parts = None;
        }
        let now = talk.now();
        let owed_at = arriving
            .owed_since()
            .map(|since| since.saturating_add(times.frame));
        if let Some(owed_at) = owed_at.filter(|at| *at <= now) {
            // The bytes in front of the owed ones do not end by themselves if the edge sends `Ping` without end.
            let seen = late.filter(|(owed, _)| *owed == owed_at);
            let (_, since) = *late.insert(seen.unwrap_or((owed_at, now)));
            if over(Some(since.saturating_add(times.frame)), now) {
                return Err(End::Stalled);
            }
        }
        let silent_at = heard.saturating_add(times.silent);
        let late_at = owed_at.map_or(silent_at, |owed_at| owed_at.min(silent_at));
        // Never a time in the past: tokio would end the wait before its driver has seen that bytes are there.
        let start = talk.start;
        let read = async {
            select! {
                biased;
                read = input.read(&mut buffer) => Some(read),
                () = until(start, Some(late_at.max(now))) => None,
            }
        };
        // Only the write gets a turn when it is stuck: an edge that sends without end must not put its end off.
        let stuck = over(talk.stuck_at(), now);
        let read = select! {
            biased;
            looked = talk.run() => {
                looked?;
                continue;
            }
            read = read, if !stuck => read,
        };
        let length = match read {
            Some(Ok(length @ 1..)) => length,
            Some(_) => return Err(End::Closed),
            None if over(owed_at, talk.now()) => return Err(End::Stalled),
            None => return Err(End::Silent),
        };
        heard = talk.now();
        let mut unread = buffer.get(..length).unwrap_or_default();
        loop {
            let may_begin = talk.unanswered < IN_FLIGHT;
            let mut budget = Budget::new(LARGEST_FRAME);
            let arrived = arriving.next(&mut unread, talk.now(), may_begin, &mut budget);
            let Some(arrived) = arrived.map_err(End::Refused)? else {
                break;
            };
            // Before the frame does anything, so that no call begins during a migration.
            talk.look_at_migration()?;
            match arrived.frame {
                EdgeToVault::Hello(_) => return Err(End::SecondHello),
                EdgeToVault::OutStore(out) => {
                    let (store, accepted) = (out.store, out.accepted);
                    talk.pass_on(OutSaid::Store { store, accepted })?;
                }
                EdgeToVault::OutStatus(status) => talk.pass_on(OutSaid::Status {
                    id: SubmissionId(status.submission_id),
                    account: AccountId(status.account.0),
                    code: said_code(status.code),
                })?,
                EdgeToVault::Ping => talk.pong_owed = true,
                EdgeToVault::SubmissionKey(key) => port.submission_key(key.signed),
                EdgeToVault::AuditHead(newest) => port.audit_head(newest),
                EdgeToVault::Deliver(deliver) => {
                    parts = talk.begin(take, &deliver, arrived.over_limits);
                }
                EdgeToVault::DeliverPiece(piece) => {
                    if let Some(parts) = &mut parts {
                        hand_over(parts, piece.bytes, talk).await?;
                    }
                }
                EdgeToVault::DeliverStop => {
                    parts = None;
                    talk.stopped();
                }
            }
            if arrived.whole {
                parts = None;
                talk.whole();
            }
        }
    }
}

fn said_code(code: OutCode) -> OutSaidCode {
    match code {
        OutCode::Send(ask) => OutSaidCode::Send(ask),
        OutCode::Later(seconds) => OutSaidCode::Later(seconds),
        OutCode::NotYet(seconds) => OutSaidCode::NotYet(seconds),
        OutCode::Accepted(number) => OutSaidCode::Accepted(number),
        OutCode::Delivered => OutSaidCode::Delivered,
        OutCode::Undelivered => OutSaidCode::Undelivered,
        OutCode::KeyExpired => OutSaidCode::KeyExpired,
        OutCode::Lost => OutSaidCode::Lost,
        OutCode::Refused(_) => OutSaidCode::Refused,
    }
}

/// Hands a piece to the thread of its record. It leaves early only for a migration, which keeps nothing.
async fn hand_over<W: AsyncWrite + Unpin, N: Fn(Notice), O: OwnLink>(
    parts: &mut Parts,
    piece: &[u8],
    talk: &mut Talk<'_, W, N, O>,
) -> Result<(), End> {
    let mut handing = pin!(parts.piece(piece));
    while !talk.withheld {
        select! {
            biased;
            looked = talk.run() => looked?,
            () = &mut handing => break,
        }
    }
    Ok(())
}

/// A record of this link without an answer.
struct Record {
    /// The ids beside `routing`: the edge knows the record by these.
    key: Key,
    /// Kept from turn to turn, or nothing would wake the loop.
    outcome: Pin<Box<dyn Future<Output = Outcome> + Send>>,
    /// Its last byte has not arrived. True for one record at most.
    arriving: bool,
    /// The outcome is there, and is [`Outcome::Stored`].
    stored: bool,
}

use buffer::Buffer;

/// Its field cannot be reached from outside: the buffer has one way in, which takes the room of a `Directory` first, and
/// one way to be emptied, which wipes. A `Directory` holds `dir_key`.
mod buffer {
    use std::ops::Deref;

    use inkfold_evp::{DeviceList, FrameError, KeyBundle, VaultToEdge};
    use zeroize::{Zeroize, Zeroizing};

    use super::DIRECTORY_ROOM;

    /// The bytes of the frame in hand. They are wiped when it is dropped too.
    #[derive(Default)]
    pub(super) struct Buffer(Zeroizing<Vec<u8>>);

    impl Buffer {
        /// Appends a frame to the empty buffer. For a `Directory` the room of the largest one is taken first, so that
        /// the buffer never moves with one in it and leaves an unwiped copy behind.
        pub(super) fn write(&mut self, frame: &VaultToEdge<'_>) -> Result<(), FrameError> {
            if matches!(frame, VaultToEdge::Directory(_)) {
                self.0.reserve_exact(DIRECTORY_ROOM);
            }
            frame.write(&mut self.0)
        }

        /// Encode the whole offer before any byte can reach the stream.
        pub(super) fn write_pair(&mut self, list: &[u8], bundle: &[u8]) -> Result<(), FrameError> {
            let bundle = KeyBundle { signed: bundle };
            if !bundle.fits_device_pair() {
                return Err(FrameError::Length);
            }
            // SCR-215 bounds both encoded frames together. Reserve before holding either.
            self.0.reserve_exact(24_245);
            self.write(&VaultToEdge::DeviceList(DeviceList { signed: list }))?;
            if let Err(error) = self.write(&VaultToEdge::KeyBundle(bundle)) {
                self.wipe();
                return Err(error);
            }
            Ok(())
        }

        /// Empties the buffer and wipes what was in it. Its room stays.
        pub(super) fn wipe(&mut self) {
            // The bytes in use only: what was in the rest of the room was wiped before.
            self.0.as_mut_slice().zeroize();
            self.0.clear();
        }

        #[cfg(test)]
        pub(super) fn held(&self) -> &Zeroizing<Vec<u8>> {
            &self.0
        }
    }

    impl Deref for Buffer {
        type Target = [u8];

        fn deref(&self) -> &[u8] {
            &self.0
        }
    }
}

/// A question to the vault: the last instant for a byte of its frame, and the frame.
type Question<'a> = Pin<Box<dyn Future<Output = (Duration, OwnFrame)> + Send + 'a>>;

/// The writing half, and all that is owed to the edge. No id leaves it but in an answer.
struct Talk<'a, W, N, O> {
    output: W,
    work: &'a Arc<Work>,
    notice: &'a N,
    migration: watch::Receiver<bool>,
    silent: Duration,
    /// The zero of the clock.
    start: Instant,
    /// The frame that is being written, until its flush returned; else empty.
    frame: Buffer,
    /// How many of its bytes the connection has taken.
    taken: usize,
    /// How many `Deliver`s it answers: one, or none if it is a `Pong`.
    answered: usize,
    /// Since when the connection has taken nothing of `frame`.
    waiting: Option<Duration>,
    records: Vec<Record>,
    /// An `Ack`, or a `Nack` with its reason. With `records` at most `unanswered`.
    answers: VecDeque<(Key, Option<Why>)>,
    /// The `Deliver`s for which no byte of an answer was offered to the connection.
    unanswered: usize,
    /// Yes or no, and not a count: one `Pong` answers any number of `Ping`s.
    pong_owed: bool,
    /// A migration runs.
    withheld: bool,
    /// Nothing more is read.
    closing: bool,
    /// When to tell the operator that all places are taken: none while one is free, and never once it was told.
    no_place_at: Option<Duration>,
    own: &'a O,
    /// Kept from turn to turn, or an edge that sends without end would keep it from ending. None while anything else
    /// is owed, so that the yes of `ask` is followed by nothing but the write.
    question: Option<Question<'a>>,
    /// Set while `frame` is one of the vault's own.
    limit: Option<Limit>,
}

/// What marks a frame of the vault's own, and what bounds it.
#[derive(Clone, Copy)]
struct Limit {
    /// The last instant for a byte of it. None for a `Directory`, which only "stuck" ends.
    due: Option<Duration>,
    /// Whether the connection was offered a byte of it.
    offered: bool,
}

impl<W: AsyncWrite + Unpin, N: Fn(Notice), O: OwnLink> Talk<'_, W, N, O> {
    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    fn stuck_at(&self) -> Option<Duration> {
        self.waiting.map(|since| since.saturating_add(self.silent))
    }

    /// Writes what is owed and takes the outcomes. It may be dropped at any await and called again. It returns when a
    /// migration has begun, when a write that was stuck has moved, and when nothing is owed on a link that is closing.
    async fn run(&mut self) -> Result<(), End> {
        loop {
            if self.look_at_migration()? || (self.closing && self.owes_nothing()) {
                return Ok(());
            }
            self.next_frame()?;
            if !self.frame.is_empty() || self.closing || self.withheld {
                self.question = None;
            } else if self.question.is_none() {
                self.question = Some(Box::pin(question(self.own, self.start)));
            }
            self.count_places();
            let now = self.now();
            let stuck_at = self.stuck_at();
            let stuck = over(stuck_at, now);
            let due = self.limit.and_then(|limit| limit.due);
            let rest = self.frame.get(self.taken..).unwrap_or_default();
            select! {
                biased;
                written = write(&mut self.output, rest, self.start, &mut self.limit),
                    if !self.frame.is_empty() =>
                {
                    match written.map_err(|_| End::Closed)? {
                        None => self.too_late()?,
                        Some(0) => {
                            self.frame.wipe();
                            self.waiting = None;
                            if self.limit.take().is_some() {
                                self.own.written();
                            }
                        }
                        Some(count) => {
                            self.taken += count;
                            self.waiting = Some(self.now());
                        }
                    }
                    if stuck {
                        return Ok(());
                    }
                }
                (index, outcome) = ended(&mut self.records) => self.ended(index, outcome),
                () = changed(&mut self.migration) => {}
                (due, frame) = answer(&mut self.question) => self.say_own(due, &frame),
                // The write reads the clock itself, and this wakes it.
                () = until(self.start, due) => {}
                // One try more for the write, as for a late read.
                () = until(self.start, stuck_at.map(|at| at.max(now))) => return Err(End::Stuck),
                () = until(self.start, self.no_place_at) => {
                    // A record of an ended link gives its place back without a word to this one.
                    self.count_places();
                    if self.no_place_at.is_some() {
                        self.no_place_at = Some(Duration::MAX);
                        (self.notice)(Notice::NoPlace);
                    }
                }
            }
        }
    }

    /// Answers what came whole, for at most the silent time.
    async fn close(&mut self) {
        self.closing = true;
        self.records.retain(|record| !record.arriving);
        let late = until(self.start, Some(self.now().saturating_add(self.silent)));
        let answer = async { while !self.owes_nothing() && self.run().await.is_ok() {} };
        select! {
            biased;
            () = answer => {}
            () = late => {}
        }
    }

    fn owes_nothing(&self) -> bool {
        self.records.is_empty()
            && self.answers.is_empty()
            && self.frame.is_empty()
            && !self.pong_owed
    }

    /// Whether a migration began just now. Then nothing is kept of any record, its id included, and no answer goes out
    /// of which the connection has taken no byte.
    fn look_at_migration(&mut self) -> Result<bool, End> {
        let runs = *self.migration.borrow_and_update();
        if self.withheld == runs {
            return Ok(false);
        }
        if !runs {
            return Err(End::MigrationOver);
        }
        self.withheld = true;
        self.records.clear();
        self.answers.clear();
        let pong = self.answered == 0 && self.limit.is_none();
        if !pong && self.taken == 0 && !self.frame.is_empty() {
            self.frame.wipe();
            self.waiting = None;
            self.limit = None;
            self.unanswered += self.answered;
        }
        Ok(true)
    }

    fn next_frame(&mut self) -> Result<(), End> {
        if !self.frame.is_empty() {
            return Ok(());
        }
        let frame = if let Some((key, why)) = self.answers.pop_front() {
            // Now, and not when the write returns: the edge can have the answer and send the next `Deliver` before.
            self.answered = 1;
            self.unanswered = self.unanswered.saturating_sub(self.answered);
            let (delivery_id, account) = (key.delivery_id, Uuid(key.account));
            match why {
                None => VaultToEdge::Ack(Ack {
                    delivery_id,
                    account,
                }),
                Some(why) => VaultToEdge::Nack(Nack {
                    delivery_id,
                    account,
                    retry_after_s: 0,
                    code: why.code(),
                }),
            }
        } else if self.pong_owed {
            self.pong_owed = false;
            self.answered = 0;
            VaultToEdge::Pong
        } else {
            return Ok(());
        };
        // None of the three can be too long.
        self.frame.write(&frame).map_err(End::Refused)?;
        self.taken = 0;
        self.waiting = Some(self.now());
        Ok(())
    }

    fn pass_on(&self, said: OutSaid) -> Result<(), End> {
        if self.own.heard(said) {
            Ok(())
        } else {
            Err(End::TooManyStores)
        }
    }

    /// Puts a frame of the vault's own in hand. The next turn of [`Self::run`] offers it to the connection.
    fn say_own(&mut self, due: Duration, own: &OwnFrame) {
        self.question = None;
        let result = match own {
            OwnFrame::DevicePair { list, bundle } => self.frame.write_pair(list, bundle),
            OwnFrame::KeyBundle(signed) => self
                .frame
                .write(&VaultToEdge::KeyBundle(KeyBundle { signed })),
            OwnFrame::Directory(signed) => self
                .frame
                .write(&VaultToEdge::Directory(Directory { signed })),
            &OwnFrame::Submit {
                id,
                account,
                key_id,
                size,
                ask,
            } => self.frame.write(&VaultToEdge::Submit(Submit {
                submission_id: id.0,
                account: Uuid(account.0),
                key_id,
                size,
                ask,
            })),
            OwnFrame::Piece(bytes) => self
                .frame
                .write(&VaultToEdge::SubmitPiece(SubmitPiece { bytes })),
            OwnFrame::Stop => self.frame.write(&VaultToEdge::SubmitStop),
            &OwnFrame::Done { id, account } => self.frame.write(&VaultToEdge::OutDone(OutDone {
                submission_id: id.0,
                account: Uuid(account.0),
            })),
        };
        // A `Directory` has no yes that grows old, so no time of its own.
        let due = (!matches!(own, OwnFrame::Directory(_))).then_some(due);
        if result.is_err() {
            return (self.notice)(Notice::OwnUnsendable);
        }
        self.answered = 0;
        self.taken = 0;
        self.waiting = Some(self.now());
        self.limit = Some(Limit {
            due,
            offered: false,
        });
    }

    /// The time of the frame in hand is over. If none of it was offered, it is thrown away and the link stays.
    fn too_late(&mut self) -> Result<(), End> {
        if self.limit.is_some_and(|limit| limit.offered) {
            return Err(End::OwnLate);
        }
        self.frame.wipe();
        self.waiting = None;
        self.limit = None;
        Ok(())
    }

    /// A `Deliver`. Gives what takes its pieces; without it they are dropped.
    fn begin<T: Take>(
        &mut self,
        take: &Arc<T>,
        deliver: &Deliver<'_>,
        over_limits: bool,
    ) -> Option<Parts> {
        self.unanswered += 1;
        if self.withheld {
            return None;
        }
        // Only here can a place be taken, so none that was free goes unseen.
        self.count_places();
        let key = Key {
            delivery_id: deliver.delivery_id,
            account: deliver.account.0,
        };
        match self.work.begin(take, deliver, over_limits) {
            Ok(Begun { parts, mut ending }) => {
                self.records.push(Record {
                    key,
                    outcome: Box::pin(async move { ending.outcome().await }),
                    arriving: true,
                    stored: false,
                });
                parts
            }
            Err(why) => {
                self.refuse(key, why);
                None
            }
        }
    }

    /// The last byte of the record that was arriving is there. Nothing happens if it had its `Nack`.
    fn whole(&mut self) {
        if let Some(index) = self.records.iter().position(|record| record.arriving) {
            if let Some(record) = self.records.get_mut(index) {
                record.arriving = false;
            }
            self.acknowledge(index);
        }
    }

    /// The edge has stopped the record that was arriving, so it takes no `Ack` for it, whatever the store says.
    fn stopped(&mut self) {
        if let Some(index) = self.records.iter().position(|record| record.arriving) {
            let record = self.records.remove(index);
            self.refuse(record.key, Why::TryAgain);
        }
    }

    fn ended(&mut self, index: usize, outcome: Outcome) {
        let why = match outcome {
            Outcome::Stored => {
                if let Some(record) = self.records.get_mut(index) {
                    record.stored = true;
                }
                return self.acknowledge(index);
            }
            Outcome::Refused(why) => why,
            // No migration runs, or the record would not be here.
            Outcome::NotMigrated => Why::NotReady,
        };
        let record = self.records.remove(index);
        self.refuse(record.key, why);
    }

    /// Queues the `Ack` if the store has the record **and** the edge has sent all of it.
    fn acknowledge(&mut self, index: usize) {
        if let Some(record) = self.records.get(index)
            && record.stored
            && !record.arriving
        {
            let record = self.records.remove(index);
            self.answers.push_back((record.key, None));
        }
    }

    fn refuse(&mut self, key: Key, why: Why) {
        self.answers.push_back((key, Some(why)));
        (self.notice)(Notice::Refused(why));
    }

    fn count_places(&mut self) {
        if self.work.taken() < IN_FLIGHT {
            self.no_place_at = None;
        } else if self.no_place_at.is_none() {
            self.no_place_at = Some(self.now().saturating_add(NO_PLACE));
        }
    }
}

/// How many bytes the connection took. Once there are none left it flushes, and gives 0. `None` if `limit` is over: then
/// nothing was offered. The clock is read in the same turn as the offer, so a loop that was held offers no late byte.
async fn write(
    output: &mut (impl AsyncWrite + Unpin),
    rest: &[u8],
    start: Instant,
    limit: &mut Option<Limit>,
) -> io::Result<Option<usize>> {
    poll_fn(|context| {
        if let Some(limit) = limit {
            if limit.due.is_some_and(|due| due <= start.elapsed()) {
                return Poll::Ready(Ok(None));
            }
            limit.offered = true;
        }
        let output = Pin::new(&mut *output);
        if rest.is_empty() {
            return output.poll_flush(context).map_ok(|()| Some(0));
        }
        output
            .poll_write(context, rest)
            .map(|written| match written? {
                0 => Err(io::ErrorKind::WriteZero.into()),
                count => Ok(Some(count)),
            })
    })
    .await
}

/// Waits until the vault has something and may say it. It takes a turn of the task before each question, so that the
/// reading has one between two of them, also with a caller that never waits.
async fn question(own: &impl OwnLink, start: Instant) -> (Duration, OwnFrame) {
    loop {
        give_way().await;
        own.ready().await;
        let due = start.elapsed().saturating_add(OWN_FRAME);
        select! {
            biased;
            answer = own.ask() => {
                if let Some(frame) = answer {
                    return (due, frame);
                }
            }
            // Not answered in time: that question is dropped.
            () = until(start, Some(due)) => {}
        }
    }
}

/// Returns at its second poll. `tokio::task::yield_now` needs a runtime feature that this crate does not have.
async fn give_way() {
    let mut gave = false;
    poll_fn(|context| {
        if gave {
            return Poll::Ready(());
        }
        gave = true;
        context.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}

/// Waits for ever without a question.
async fn answer(question: &mut Option<Question<'_>>) -> (Duration, OwnFrame) {
    match question {
        Some(question) => question.await,
        None => pending().await,
    }
}

/// The next outcome, and the place of its record in the list. None that has come is asked for again.
async fn ended(records: &mut [Record]) -> (usize, Outcome) {
    poll_fn(|context| {
        for (index, record) in records.iter_mut().enumerate() {
            if !record.stored
                && let Poll::Ready(outcome) = record.outcome.as_mut().poll(context)
            {
                return Poll::Ready((index, outcome));
            }
        }
        Poll::Pending
    })
    .await
}

/// Waits for ever if nobody can change it any more.
async fn changed(migration: &mut watch::Receiver<bool>) {
    if migration.changed().await.is_err() {
        pending::<()>().await;
    }
}

/// The one place that sets a timer. Without a time, or with one beyond the clock, it waits for ever.
async fn until(start: Instant, at: Option<Duration>) {
    match at.and_then(|at| start.checked_add(at)) {
        Some(at) => sleep_until(at).await,
        None => pending().await,
    }
}

fn over(at: Option<Duration>, now: Duration) -> bool {
    at.is_some_and(|at| at <= now)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A holder that is never asked.
    struct Nothing;

    impl OwnLink for Nothing {
        fn ready(&self) -> impl Future<Output = ()> + Send {
            pending()
        }
        fn ask(&self) -> impl Future<Output = Option<OwnFrame>> + Send {
            pending()
        }
        fn written(&self) {}
        fn heard(&self, _: OutSaid) -> bool {
            true
        }
    }

    struct Observe(std::sync::atomic::AtomicBool);

    impl OwnLink for Observe {
        fn ready(&self) -> impl Future<Output = ()> + Send {
            pending()
        }
        fn ask(&self) -> impl Future<Output = Option<OwnFrame>> + Send {
            pending()
        }
        fn written(&self) {}
        fn heard(&self, _: OutSaid) -> bool {
            true
        }
        fn ended(&self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl Take for Nothing {
        fn take(
            &self,
            _: &crate::Checked,
            _: &[u8],
            _: &[u8],
            _: &mut dyn std::io::Read,
        ) -> Outcome {
            panic!("a ping and a hello do not write a record");
        }
    }

    impl Port for Nothing {
        fn submission_key(&self, _: &[u8]) {}
        fn audit_head(&self, _: AuditHead) {}
    }

    #[test]
    fn terminal_result_is_reported_before_a_blocked_pong_drains() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

        use tokio::io::AsyncWriteExt;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (mut peer, mut stream) = io::duplex(64);
            // Fill the vault-to-edge half first, leaving no way to write the owed Pong.
            stream.write_all(&[0; 64]).await.unwrap();
            let mut frames = Vec::new();
            EdgeToVault::Ping.write(&mut frames).unwrap();
            EdgeToVault::Hello(inkfold_evp::Hello { proto: 1 })
                .write(&mut frames)
                .unwrap();
            peer.write_all(&frames).await.unwrap();
            let own = Observe(AtomicBool::new(false));
            let work = Arc::default();
            let take = Arc::new(Nothing);
            let mut link = pin!(run_link(
                stream,
                &work,
                &take,
                &Nothing,
                &own,
                &|_| {},
                watch::channel(false).1,
                Times {
                    silent: Duration::from_secs(120),
                    frame: Duration::from_secs(60),
                },
            ));
            poll_fn(|context| {
                assert!(link.as_mut().poll(context).is_pending());
                assert!(own.0.load(SeqCst));
                Poll::Ready(())
            })
            .await;
            let mut filled = [0; 64];
            peer.read_exact(&mut filled).await.unwrap();
            assert_eq!(link.await, (End::SecondHello, false));
        });
    }

    /// Card T17d1, test 6, where the loop writes. That the memory is wiped no test can see without `unsafe`.
    #[test]
    fn the_buffer_is_wiped_on_drop_and_never_moves_with_a_directory_in_it() {
        let work = Arc::default();
        let notice = |_: Notice| {};
        let mut talk = Talk {
            output: io::sink(),
            work: &work,
            notice: &notice,
            migration: watch::channel(false).1,
            silent: Duration::ZERO,
            start: Instant::now(),
            frame: Buffer::default(),
            taken: 0,
            answered: 0,
            waiting: None,
            records: Vec::new(),
            answers: VecDeque::new(),
            unanswered: 0,
            pong_owed: false,
            withheld: false,
            closing: false,
            no_place_at: None,
            own: &Nothing,
            question: None,
            limit: None,
        };
        let directory = |length| OwnFrame::Directory(Zeroizing::new(vec![7; length]));
        talk.say_own(Duration::ZERO, &directory(20));
        // This line does not compile unless the buffer is wiped on drop.
        let held: &Zeroizing<Vec<u8>> = talk.frame.held();
        let (at, room) = (held.as_ptr(), held.capacity());
        // Room for the largest `Directory` frame, and not that of the largest frame of any type.
        assert!((398_648..LARGEST_FRAME).contains(&room), "{room}");
        talk.frame.wipe();
        assert!(talk.frame.is_empty());
        talk.say_own(Duration::ZERO, &directory(LARGEST_DIRECTORY));
        assert_eq!(talk.frame.len(), 398_648);
        let held = talk.frame.held();
        assert_eq!((held.as_ptr(), held.capacity()), (at, room));
    }
}
