//! One connection to the vault, from bytes to the window (cards T15d1, T15d4 and T15d2; spec B5.3, SCR-036,
//! SCR-043, SCR-054, SCR-055). The caller brings a stream that is past its `Welcome`; the records and the bytes of `Deliver` are
//! behind [`Port`].

use std::convert::Infallible;
use std::future::pending;
use std::mem;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use inkfold_evp::{
    Answer, Budget, EdgeToVault, FrameError, IN_FLIGHT, Incoming, Key, LARGEST_FRAME, Offer,
    VaultToEdge, Window,
};
use tokio::io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::select;
use tokio::time::{Instant, timeout_at};
use zeroize::{Zeroize, Zeroizing};

use crate::attempts::Notice;
use crate::out::OutFrame;

/// The read buffer.
const READ: usize = 4096;

/// How long all four places may be without an answer before the operator hears of it. Longer than any commit
/// should take; a migration may pass it.
const NO_ANSWER: Duration = Duration::from_secs(3600);

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> Stream for S {}

/// The spool, and the encoder of `Deliver`.
///
/// The calls take `&self` because the link reads, writes and waits for the next record at the same time.
pub trait Port: Sync {
    /// A record that was read whole and checked, and not sent yet.
    type Record: Send;

    /// The right to delete the file of one record. Only [`Port::deliver`] makes one, and only for a whole record.
    /// Dropping it lets the record be read again.
    type Sent: Send;

    /// Waits for the next record to offer. Dropping the wait must lose no record. A record that was given is not
    /// given again before a restart, unless its deletion failed after [`Port::delivered`]: then it is given again
    /// after a wait (SCR-042, open point 1). A port that is always ready with records already held may never let
    /// the thread go.
    fn next(&self) -> impl Future<Output = Key> + Send;

    /// The first read of the whole record, in which no byte goes out. The link waits for one at a time. Dropping
    /// the wait must lose nothing: the record is read again on a later link.
    fn read(&self, key: Key) -> impl Future<Output = Result<Self::Record, NotRead>> + Send;

    /// Writes the record in whole frames. `Some` if its last byte was written. `None` if it was stopped before
    /// that and the connection can go on. Without `stop`, `None` is only for a record whose `Deliver` went out: the
    /// vault sends no `Nack` for one that it never saw, and that would hold a place until the link ends. The port looks at `stop` before each frame: when it is set, the vault
    /// has refused the record. On an error the link ends, and the record goes again on a later one.
    fn deliver(
        &self,
        record: Self::Record,
        stop: &AtomicBool,
        out: &mut (impl AsyncWrite + Unpin + Send),
    ) -> impl Future<Output = Result<Option<Self::Sent>, NotWhole>> + Send;

    /// The vault has this record, so its file may be deleted. Never called for another reason. It must not
    /// block, so it must not delete the file itself: the link stands still until it returns.
    fn delivered(&self, sent: Self::Sent);

    /// Ends as soon as the spool has stopped, and at once if it had before. Several may wait.
    fn stopped(&self) -> impl Future<Output = ()> + Send;

    /// The `signed` of a `KeyBundle`, which nobody has checked. It must not block either.
    fn key_bundle(&self, signed: &[u8]);

    /// Adjacent signed bytes from this connection. The product port keeps bare-bundle behavior
    /// until T24e4 joins verification and storage. Neither path may block.
    fn device_pair(&self, _list: &[u8], bundle: &[u8]) {
        self.key_bundle(bundle);
    }

    /// The `signed` of a `Directory`, which nobody has checked. It must not block either: what it takes to check and
    /// to store it happens elsewhere. **`dir_key` is in it.**
    fn directory(&self, signed: &[u8]);

    /// A link is up from now on, or is down from now on. Each call closes the connection of `edge-out`.
    fn out_link(&self, up: bool);

    /// A whole frame of outgoing mail from the vault. `Err` is a fault of the vault: the link ends with it.
    fn out_frame(&self, frame: &VaultToEdge<'_>) -> Result<(), FrameError>;

    /// Ends when the pipe holds no frame for `edge-out`, and at once if it holds none. The link reads nothing while
    /// it waits.
    fn out_room(&self) -> impl Future<Output = ()> + Send;

    /// The next whole frame for the vault: one of `edge-out`, or the pipe's own `Later`. Dropping the wait loses
    /// nothing. The frame has its place in the pipe until it is dropped.
    fn out_next(&self) -> impl Future<Output = OutFrame> + Send;
}

/// Why a record was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotRead {
    /// This one cannot be read now. It waits as after a `Nack`, and the link stays.
    Record,
    /// The spool has stopped.
    Spool,
}

/// Why a record was left in the middle of a frame, or the connection cannot go on behind it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotWhole {
    /// The stream failed.
    Stream,
    /// The rest of the frame cannot be had.
    Record,
    /// The spool has stopped.
    Spool,
}

/// The spool has stopped, so this process opens no further connection (SCR-054, decision 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpoolStopped;

/// Why a connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// The vault closed the connection, or it broke.
    Closed,
    Refused(FrameError),
    /// The rest of a frame was not there in time.
    Stalled,
    /// The port left a frame unfinished.
    Unfinished,
    /// An `Ack` for a record that was still being written, or was stopped.
    EarlyAnswer,
    SpoolStopped,
    /// A `Welcome`: the link is past its own, so this is a second one.
    SecondWelcome,
    /// No byte arrived for the silent time, and the connection took none of a record either.
    Silent,
    /// Bytes waited to be written for the silent time, and the connection took none.
    Stuck,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ended {
    pub why: End,
    /// How many answers were for a record that was not in flight.
    pub not_in_flight: u64,
}

/// The times of a link. The caller passes them; `inkfold-evp` has the constants.
#[derive(Clone, Copy)]
pub struct Times {
    /// How long a frame may take, from its first byte to its last.
    pub frame: Duration,
    /// How often a `Ping` falls due. Not zero.
    pub ping_every: Duration,
    /// How long the link may be silent, or stuck.
    pub silent: Duration,
}

/// What outlives the connections.
pub struct Link {
    window: Window,
    capacity: usize,
    /// A record that the window had no memory for. It is offered again after the next event.
    kept: Option<Key>,
    /// How many records may have been bad at the last `Ack`.
    may_be_bad: usize,
    /// The zero of the window's clock.
    start: Instant,
    times: Times,
}

impl Link {
    /// `capacity` and `seed` are those of [`Window::new`].
    pub fn new(capacity: usize, seed: u64, times: Times) -> Self {
        Self {
            window: Window::new(capacity, seed),
            capacity,
            kept: None,
            may_be_bad: 0,
            start: Instant::now(),
            times,
        }
    }

    /// Serves one connection until it ends, and closes it. Call it after `Welcome`. The attempts and their
    /// `Backoff` are the caller's. If the caller drops the future, the next call counts that link as lost. `notice`
    /// must not block.
    pub async fn serve(
        &mut self,
        stream: impl Stream,
        port: &impl Port,
        notice: &(impl Fn(Notice) + Sync),
    ) -> Ended {
        self.window.link_up();
        port.out_link(true);
        // Also when this future is dropped.
        let _up = Up(port);
        let mut not_in_flight = 0;
        // In a box, because each future around it would hold its buffer twice.
        let run = Box::pin(self.run(stream, port, notice, &mut not_in_flight));
        let why = match unless_stopped(port, run).await {
            Ok(Err(why)) => why,
            Err(SpoolStopped) => End::SpoolStopped,
        };
        self.window.link_down(self.start.elapsed());
        Ended { why, not_in_flight }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one select, whose arms share these locals"
    )]
    async fn run<P: Port>(
        &mut self,
        stream: impl Stream,
        port: &P,
        notice: &(impl Fn(Notice) + Sync),
        not_in_flight: &mut u64,
    ) -> Result<Infallible, End> {
        let times = self.times;
        let up = self.start.elapsed();
        let notes = Mutex::new(Notes {
            waiting: None,
            record: up,
        });
        let (mut input, output) = io::split(stream);
        let output = Watched::new(output, &notes, self.start);
        let mut incoming = Incoming::new();
        // A whole small `Directory`, `dir_key` included, fits in it, so each read is wiped once it is handled
        // (card T15k, deliverable 9), and the whole array when the link ends.
        let mut buffer = Zeroizing::new([0; READ]);
        // When the last byte arrived.
        let mut heard = up;
        let mut ping_due = up.saturating_add(times.ping_every);
        // Yes or no, and not a count: one `Ping` asks as much as three.
        let mut ping_owed = false;
        // At most one record is in `reading` or `read`. No byte of it is on this link.
        let mut reading = pin!(None);
        // The rest of a read that waits behind a frame of outgoing mail: where it is in `buffer`.
        let mut held: Option<(usize, usize)> = None;
        // A frame for the vault that was taken from the pipe and not written yet.
        let mut status = None;
        let mut read: Option<(Key, P::Record)> = None;
        let stop = AtomicBool::new(false);
        let mut sent = Sent::new(&stop, not_in_flight);
        // Either the writing half is free, or `writing` has it and `sent.going` names the record, none for a `Ping`.
        let mut free = Some(output);
        let mut writing = pin!(None);
        loop {
            if let Some(key) = self.kept.take() {
                self.offer(key);
            }
            let now = self.start.elapsed();
            while ping_due <= now {
                ping_owed = true;
                ping_due = ping_due.saturating_add(times.ping_every);
            }
            if over(sent.tell_at, now) {
                sent.tell_at = None;
                notice(Notice::NoAnswer);
            }
            let stuck_at = look(&notes).stuck_at(times.silent);
            // Then only the write gets a turn, and only one. One, because the loop itself may have been held up;
            // only the write, because a vault that sends without end must not put this off.
            let stuck = over(stuck_at, now);
            let mut wake = None;
            if let Some(output) = free.take() {
                // Asked for here too, so that it goes before a record that is ready at the same time.
                status = status.or_else(|| ready_now(port.out_next()));
                if ping_owed {
                    ping_owed = false;
                    writing.set(Some(write(port, Next::Ping, &stop, output)));
                } else if let Some(status) = status.take() {
                    writing.set(Some(write(port, Next::Out(status), &stop, output)));
                } else if let Some((key, record)) = read.take() {
                    sent.going = Some((key, false));
                    stop.store(false, Ordering::Relaxed);
                    writing.set(Some(write(port, Next::Record(record), &stop, output)));
                } else {
                    // The writer stays free, so that a `Ping` passes while the file is read.
                    free = Some(output);
                    if reading.is_none() {
                        if let Some(key) = self.window.send(now) {
                            reading.set(Some(async move { (key, port.read(key).await) }));
                        } else {
                            wake = self.window.next_send(now);
                        }
                    }
                }
            }
            let wake = [Some(ping_due), stuck_at, sent.tell_at, wake];
            let wake = wake.into_iter().flatten().min();
            let room = self.kept.is_none() && self.window.len() < self.capacity;
            // From the first byte of the frame, so that bytes that drip in do not extend it.
            let stalled = incoming
                .began()
                .map(|began| began.saturating_add(times.frame));
            let late = look(&notes)
                .silent_at(heard, times.silent)
                .min(stalled.unwrap_or(Duration::MAX));
            select! {
                arrived = within(self.start, Some(late), input.read(&mut buffer[..])), if !stuck && held.is_none() => {
                    let now = self.start.elapsed();
                    let length = match arrived {
                        Some(Ok(length @ 1..)) => length,
                        Some(_) => return Err(End::Closed),
                        None => match look(&notes).late(heard, stalled, times.silent, now) {
                            Some(end) => return Err(end),
                            None => continue,
                        },
                    };
                    heard = now;
                    let read = buffer.get(..length).unwrap_or_default();
                    let taken = self.arrived(read, now, &mut incoming, &mut sent, port, notice)?;
                    buffer.get_mut(..taken.unwrap_or(length)).unwrap_or_default().zeroize();
                    held = taken.map(|taken| (taken, length));
                }
                () = port.out_room(), if held.is_some() && !stuck => {
                    // The pause was ours: it counts neither as silence of the vault nor as time of a frame.
                    let now = self.start.elapsed();
                    heard = now;
                    let (from, end) = held.take().unwrap_or_default();
                    let read = buffer.get(from..end).unwrap_or_default();
                    let taken = self.arrived(read, now, &mut incoming, &mut sent, port, notice)?;
                    let taken = taken.map(|taken| from + taken);
                    buffer.get_mut(from..taken.unwrap_or(end)).unwrap_or_default().zeroize();
                    held = taken.map(|taken| (taken, end));
                }
                frame = port.out_next(), if free.is_some() && status.is_none() && !stuck => status = Some(frame),
                key = port.next(), if room && !stuck => self.offer(key),
                (key, done) = turn(reading.as_mut()), if !stuck => {
                    reading.set(None);
                    read = self.was_read(key, done)?;
                }
                // Not a time in the past: tokio would end the wait before its driver has seen that a socket has room.
                written = within(self.start, stuck.then_some(now), turn(writing.as_mut())) => {
                    let Some(written) = written else {
                        if over(look(&notes).stuck_at(times.silent), self.start.elapsed()) {
                            return Err(End::Stuck);
                        }
                        continue;
                    };
                    let (output, whole) = written?;
                    free = Some(output);
                    writing.set(None);
                    self.was_written(&mut sent, whole);
                }
                _ = within(self.start, wake, pending::<()>()), if !stuck => {}
            }
        }
    }

    fn offer(&mut self, key: Key) {
        if self.window.offer(key) == Offer::Full {
            self.kept = Some(key);
        }
    }

    /// What bytes do that arrived. It stops behind a frame of outgoing mail, and says how many bytes it took then.
    fn arrived<P: Port>(
        &mut self,
        read: &[u8],
        now: Duration,
        incoming: &mut Incoming,
        sent: &mut Sent<'_, P::Sent>,
        port: &P,
        notice: &impl Fn(Notice),
    ) -> Result<Option<usize>, End> {
        let mut unread = read;
        while let Some(frame) = incoming
            .next(&mut unread, now, &mut Budget::new(LARGEST_FRAME))
            .map_err(End::Refused)?
        {
            if self.frame(frame, now, sent, port, notice)? {
                return Ok(Some(read.len() - unread.len()));
            }
        }
        Ok(None)
    }

    /// The first read of a record is over. Gives the record, if it can go.
    fn was_read<R>(&mut self, key: Key, read: Result<R, NotRead>) -> Result<Option<(Key, R)>, End> {
        match read {
            Ok(record) => Ok(Some((key, record))),
            Err(NotRead::Record) => {
                // No byte went out, and the record takes its step (SCR-054, decision 4).
                let _waits_again = self.window.nack(key, 0, self.start.elapsed());
                Ok(None)
            }
            Err(NotRead::Spool) => Err(End::SpoolStopped),
        }
    }

    /// The writing half is free again. If it was lent for a record, its body is over; without a `whole` it was
    /// stopped.
    fn was_written<S>(&mut self, sent: &mut Sent<'_, S>, whole: Option<S>) {
        let Some((key, refused)) = sent.going.take() else {
            return;
        };
        let now = self.start.elapsed();
        self.window.body_sent(key, now);
        // One that had its `Nack` waits again already, and the right to delete it is dropped here.
        if !refused {
            sent.unanswered.push((key, whole));
            if sent.unanswered.len() >= IN_FLIGHT {
                sent.tell_at = Some(now.saturating_add(NO_ANSWER));
            }
        }
    }

    /// What a frame does. `true` for one of outgoing mail, which the pipe may hold now.
    fn frame<P: Port>(
        &mut self,
        frame: VaultToEdge<'_>,
        now: Duration,
        sent: &mut Sent<'_, P::Sent>,
        port: &P,
        notice: &impl Fn(Notice),
    ) -> Result<bool, End> {
        // `code` has no meaning yet: every one is "try later" (SCR-043, sentence 7).
        let list = sent.device_list.take();
        let (delivery_id, account, refused) = match frame {
            VaultToEdge::Ack(ack) => (ack.delivery_id, ack.account.0, None),
            VaultToEdge::Nack(nack) => (nack.delivery_id, nack.account.0, Some(nack.retry_after_s)),
            VaultToEdge::DeviceList(list) => {
                sent.device_list = Some(Zeroizing::new(list.signed.to_vec()));
                return Ok(false);
            }
            VaultToEdge::KeyBundle(bundle) => {
                if let Some(list) = list {
                    if !bundle.fits_device_pair() {
                        return Err(End::Refused(FrameError::Length));
                    }
                    port.device_pair(&list, bundle.signed);
                } else {
                    port.key_bundle(bundle.signed);
                }
                return Ok(false);
            }
            VaultToEdge::Directory(directory) => {
                port.directory(directory.signed);
                return Ok(false);
            }
            VaultToEdge::Pong => return Ok(false),
            VaultToEdge::Welcome(_) => return Err(End::SecondWelcome),
            VaultToEdge::Submit(_)
            | VaultToEdge::SubmitPiece(_)
            | VaultToEdge::SubmitStop
            | VaultToEdge::OutDone(_) => {
                port.out_frame(&frame).map_err(End::Refused)?;
                return Ok(true);
            }
        };
        let key = Key {
            delivery_id,
            account,
        };
        let answer = if let Some(retry_after_s) = refused {
            if sent.refuse(key) {
                self.window.nack(key, retry_after_s, now)
            } else {
                Answer::NotInFlight
            }
        } else if let Some(whole) = sent.accept(key)? {
            let before = self.window.may_be_bad();
            let answer = self.window.ack(key);
            if answer == Answer::Delivered {
                port.delivered(whole);
                let may_be_bad = self.window.may_be_bad();
                // Without the one that leaves now, or it would hide one that joined. If that one was never told,
                // this gives a notice too many, and never one too few.
                let left = before.saturating_sub(may_be_bad);
                let told = mem::replace(&mut self.may_be_bad, may_be_bad).saturating_sub(left);
                if may_be_bad > told {
                    notice(Notice::MayBeBad(may_be_bad));
                }
            }
            answer
        } else {
            Answer::NotInFlight
        };
        if answer == Answer::NotInFlight {
            *sent.not_in_flight = sent.not_in_flight.saturating_add(1);
        }
        Ok(false)
    }
}

/// The records that were begun on this connection and have no answer. It is dropped with the connection
/// (SCR-042). The window counts a record from [`Window::send`] on, before its first byte, so an answer is looked
/// up here first, and the window hears only of one that is here.
struct Sent<'a, S> {
    /// The record that is being written, until its last flush returned, and whether it had its `Nack`.
    going: Option<(Key, bool)>,
    /// Those whose body is over, at most [`IN_FLIGHT`]. None in place of the `S` if it was stopped.
    unanswered: Vec<(Key, Option<S>)>,
    /// When to tell the operator that no answer comes: none before all places are taken, and after it was told.
    tell_at: Option<Duration>,
    /// Tells the port to stop the record that is being written.
    stop: &'a AtomicBool,
    not_in_flight: &'a mut u64,
    /// Opaque scratch for the very next frame on this connection.
    device_list: Option<Zeroizing<Vec<u8>>>,
}

impl<'a, S> Sent<'a, S> {
    fn new(stop: &'a AtomicBool, not_in_flight: &'a mut u64) -> Self {
        Self {
            going: None,
            unanswered: Vec::with_capacity(IN_FLIGHT),
            tell_at: None,
            stop,
            not_in_flight,
            device_list: None,
        }
    }

    /// An `Ack`: the right to delete the record, or none if it is not here.
    fn accept(&mut self, key: Key) -> Result<Option<S>, End> {
        if self.going.is_some_and(|(going, _)| going == key) {
            return Err(End::EarlyAnswer);
        }
        match self.answered(key) {
            Some((_, whole)) => whole.map(Some).ok_or(End::EarlyAnswer),
            None => Ok(None),
        }
    }

    /// A `Nack`: whether the record is here and had none yet. The port is told to stop what is still being written.
    fn refuse(&mut self, key: Key) -> bool {
        if let Some((_, refused)) = self.going.as_mut().filter(|(going, _)| *going == key) {
            self.stop.store(true, Ordering::Relaxed);
            return !mem::replace(refused, true);
        }
        self.answered(key).is_some()
    }

    fn answered(&mut self, key: Key) -> Option<(Key, Option<S>)> {
        let index = self.unanswered.iter().position(|(sent, _)| *sent == key)?;
        self.tell_at = None;
        Some(self.unanswered.swap_remove(index))
    }
}

/// What the loop has to know about the writing half while the port holds it.
#[derive(Clone, Copy)]
struct Notes {
    /// Since when a write or a flush waits without a byte taken.
    waiting: Option<Duration>,
    /// When the connection last took bytes of a record; at first the start of the link.
    record: Duration,
}

impl Notes {
    fn stuck_at(self, silent: Duration) -> Option<Duration> {
        self.waiting.map(|since| since.saturating_add(silent))
    }

    fn silent_at(self, heard: Duration, silent: Duration) -> Duration {
        self.record.max(heard).saturating_add(silent)
    }

    /// Whether the link ends now that nothing came in time. The times may have moved while the timer ran. A write
    /// that is over its time comes first, and the next turn of the loop looks at it.
    fn late(
        self,
        heard: Duration,
        stalled: Option<Duration>,
        silent: Duration,
        now: Duration,
    ) -> Option<End> {
        if over(self.stuck_at(silent), now) {
            None
        } else if over(stalled, now) {
            Some(End::Stalled)
        } else {
            over(Some(self.silent_at(heard, silent)), now).then_some(End::Silent)
        }
    }
}

fn look(notes: &Mutex<Notes>) -> Notes {
    *notes.lock().unwrap_or_else(PoisonError::into_inner)
}

fn over(at: Option<Duration>, now: Duration) -> bool {
    at.is_some_and(|at| at <= now)
}

/// The writing half, which notes what the connection takes.
struct Watched<'a, W> {
    inner: W,
    notes: &'a Mutex<Notes>,
    start: Instant,
    /// It was lent for a record. A `Ping` is no progress: a dead connection still takes 5 bytes (SCR-055).
    record: bool,
}

impl<'a, W> Watched<'a, W> {
    fn new(inner: W, notes: &'a Mutex<Notes>, start: Instant) -> Self {
        Self {
            inner,
            notes,
            start,
            record: false,
        }
    }

    /// After each write and flush that did not fail: whether it `waits`, or bytes were taken.
    fn note(&self, waits: bool) {
        let now = self.start.elapsed();
        let mut notes = self.notes.lock().unwrap_or_else(PoisonError::into_inner);
        if waits {
            notes.waiting.get_or_insert(now);
        } else {
            notes.waiting = None;
            if self.record {
                notes.record = now;
            }
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Watched<'_, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.inner).poll_write(context, bytes);
        if !matches!(written, Poll::Ready(Ok(0) | Err(_))) {
            self.note(written.is_pending());
        }
        written
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flushed = Pin::new(&mut self.inner).poll_flush(context);
        if !matches!(flushed, Poll::Ready(Err(_))) {
            self.note(flushed.is_pending());
        }
        flushed
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

/// What the writing half is lent for.
enum Next<R> {
    Ping,
    /// A frame of outgoing mail: no progress of a record, as a `Ping`.
    Out(OutFrame),
    Record(R),
}

/// Writes one record, frame of outgoing mail or `Ping`. Gives the writing half back, and what the port made of a
/// whole record.
async fn write<'a, P: Port, W: AsyncWrite + Unpin + Send>(
    port: &P,
    next: Next<P::Record>,
    stop: &AtomicBool,
    mut output: Watched<'a, W>,
) -> Result<(Watched<'a, W>, Option<P::Sent>), End> {
    output.record = matches!(next, Next::Record(_));
    let mut whole = None;
    // Dropped behind the flush, which frees its place in the pipe.
    let mut out = None;
    match next {
        Next::Record(record) => {
            let written = port.deliver(record, stop, &mut output).await;
            whole = written.map_err(|not_whole| match not_whole {
                NotWhole::Stream => End::Closed,
                NotWhole::Record => End::Unfinished,
                NotWhole::Spool => End::SpoolStopped,
            })?;
        }
        Next::Out(frame) => {
            let frame = out.insert(frame);
            output
                .write_all(frame.bytes())
                .await
                .map_err(|_| End::Closed)?;
        }
        Next::Ping => {
            let mut ping = Vec::new();
            // It has no fields, so it is never refused.
            EdgeToVault::Ping.write(&mut ping).map_err(End::Refused)?;
            output.write_all(&ping).await.map_err(|_| End::Closed)?;
        }
    }
    output.flush().await.map_err(|_| End::Closed)?;
    drop(out);
    Ok((output, whole))
}

/// What `work` gives, if it does at once.
fn ready_now<F: Future>(work: F) -> Option<F::Output> {
    match pin!(work).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// Tells the port at the end that the link is down.
struct Up<'a, P: Port>(&'a P);

impl<P: Port> Drop for Up<'_, P> {
    fn drop(&mut self) {
        self.0.out_link(false);
    }
}

/// Goes on with `work`, and leaves it where it is when this is dropped. Without any it waits for ever.
async fn turn<F: Future>(work: Pin<&mut Option<F>>) -> F::Output {
    match work.as_pin_mut() {
        Some(work) => work.await,
        None => pending().await,
    }
}

/// Does `work` until the spool stops, and drops it then. The port is asked first each time, so that `work` does
/// nothing more once the spool has stopped.
pub async fn unless_stopped<T>(
    port: &impl Port,
    work: impl Future<Output = T>,
) -> Result<T, SpoolStopped> {
    select! {
        biased;
        () = port.stopped() => Err(SpoolStopped),
        done = work => Ok(done),
    }
}

/// The one place that sets a timer. `None` if `work` was not done at `deadline`, counted from `start`. It gets
/// one try even when the deadline has passed. Without a deadline, or with one beyond the clock, it waits for ever.
pub async fn within<T>(
    start: Instant,
    deadline: Option<Duration>,
    work: impl Future<Output = T>,
) -> Option<T> {
    match deadline.and_then(|deadline| start.checked_add(deadline)) {
        Some(deadline) => timeout_at(deadline, work).await.ok(),
        None => Some(work.await),
    }
}

#[cfg(test)]
pub mod tests;

#[cfg(test)]
mod flight_tests;
