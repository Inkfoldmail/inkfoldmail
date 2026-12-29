//! One connection to the vault, from bytes to the window (cards T15d1 and T15d4; spec B5.3, SCR-036, SCR-043,
//! SCR-055). The caller brings a stream that is past its `Welcome`; the records and the bytes of `Deliver` are
//! behind [`Port`].

use std::convert::Infallible;
use std::future::pending;
use std::pin::{Pin, pin};
use std::sync::{Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use inkfold_evp::{
    Answer, Budget, EdgeToVault, FrameError, Incoming, Key, LARGEST_FRAME, Offer, VaultToEdge,
    Window,
};
use tokio::io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::select;
use tokio::time::{Instant, timeout_at};

/// The read buffer.
const READ: usize = 4096;

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> Stream for S {}

/// The spool, and the encoder of `Deliver`. Provisional: neither is built.
///
/// The calls take `&self` because the link reads, writes and waits for the next record at the same time.
pub trait Port: Sync {
    /// Waits for the next record to offer. It must be fit to send: the link has no way to give one back.
    /// Dropping the wait must lose no record. A record that was given is not given again before a restart,
    /// unless its deletion failed after [`Port::delivered`]: then it is given again after a wait (SCR-042,
    /// open point 1). A port that is always ready with records already held may never let the thread go.
    fn next(&self) -> impl Future<Output = Key> + Send;

    /// Writes the whole `Deliver` of the record, and returns when its last byte was written. On an error the
    /// link ends, and the record goes again on a later one.
    fn deliver(
        &self,
        key: Key,
        out: &mut (impl AsyncWrite + Unpin + Send),
    ) -> impl Future<Output = Result<(), NotWhole>> + Send;

    /// The vault has this record, so its file may be deleted. Told once each time that the record was given,
    /// and never for another reason. It must not block, so it must not delete the file itself: the link stands
    /// still until it returns.
    fn delivered(&self, key: Key);

    /// The `signed` of a `KeyBundle`, which nobody has checked. It must not block either.
    fn key_bundle(&self, signed: &[u8]);
}

/// Why a `Deliver` was not written to its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotWhole {
    /// The stream failed.
    Stream,
    /// The rest of the record cannot be had, also if not one byte was written.
    Record,
}

/// Why a connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// The vault closed the connection, or it broke.
    Closed,
    Refused(FrameError),
    /// The rest of a frame was not there in time.
    Stalled,
    /// The port left a record unfinished.
    Unfinished,
    /// An `Ack` or a `Nack` for the record that was still being written.
    EarlyAnswer,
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
            start: Instant::now(),
            times,
        }
    }

    /// Serves one connection until it ends, and closes it. Call it after `Welcome`. The attempts and their
    /// `Backoff` are the caller's. If the caller drops the future, the next call counts that link as lost.
    pub async fn serve(&mut self, stream: impl Stream, port: &impl Port) -> Ended {
        self.window.link_up();
        let mut not_in_flight = 0;
        let Err(why) = self.run(stream, port, &mut not_in_flight).await;
        self.window.link_down(self.start.elapsed());
        Ended { why, not_in_flight }
    }

    async fn run(
        &mut self,
        stream: impl Stream,
        port: &impl Port,
        not_in_flight: &mut u64,
    ) -> Result<Infallible, End> {
        let times = self.times;
        let up = self.start.elapsed();
        let notes = Mutex::new(Notes {
            waiting: None,
            record: up,
        });
        let (mut input, output) = io::split(stream);
        let output = Watched {
            inner: output,
            notes: &notes,
            start: self.start,
            record: false,
        };
        let mut incoming = Incoming::new();
        let mut buffer = [0; READ];
        // When the last byte arrived.
        let mut heard = up;
        let mut ping_due = up.saturating_add(times.ping_every);
        // Yes or no, and not a count: one `Ping` asks as much as three.
        let mut ping_owed = false;
        // Either the writing half is free, or `writing` has it and `going` names the record, none for a `Ping`.
        let mut free = Some(output);
        let mut going = None;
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
            let stuck_at = look(&notes).stuck_at(times.silent);
            // Then only the write gets a turn, and only one. One, because the loop itself may have been held up;
            // only the write, because a vault that sends without end must not put this off.
            let stuck = over(stuck_at, now);
            let mut wake = None;
            // Only when the writer is free: a record is in flight from its first byte (SCR-043, sentence 3).
            if let Some(output) = free.take() {
                if ping_owed {
                    ping_owed = false;
                    writing.set(Some(write(port, None, output)));
                } else {
                    going = self.window.send(now);
                    if going.is_some() {
                        writing.set(Some(write(port, going, output)));
                    } else {
                        free = Some(output);
                        wake = self.window.next_send(now);
                    }
                }
            }
            let wake = [Some(ping_due), stuck_at, wake].into_iter().flatten().min();
            let room = self.kept.is_none() && self.window.len() < self.capacity;
            // From the first byte of the frame, so that bytes that drip in do not extend it.
            let stalled = incoming
                .began()
                .map(|began| began.saturating_add(times.frame));
            let late = look(&notes)
                .silent_at(heard, times.silent)
                .min(stalled.unwrap_or(Duration::MAX));
            select! {
                read = within(self.start, Some(late), input.read(&mut buffer)), if !stuck => {
                    let now = self.start.elapsed();
                    let mut unread = match read {
                        Some(Ok(length @ 1..)) => buffer.get(..length).unwrap_or_default(),
                        Some(_) => return Err(End::Closed),
                        None => match look(&notes).late(heard, stalled, times.silent, now) {
                            Some(end) => return Err(end),
                            None => continue,
                        },
                    };
                    heard = now;
                    while let Some(frame) = incoming
                        .next(&mut unread, now, &mut Budget::new(LARGEST_FRAME))
                        .map_err(End::Refused)?
                    {
                        if self.frame(frame, now, going, port)? == Some(Answer::NotInFlight) {
                            *not_in_flight = not_in_flight.saturating_add(1);
                        }
                    }
                }
                key = port.next(), if room && !stuck => self.offer(key),
                // Not a time in the past: tokio would end the wait before its driver has seen that a socket has room.
                written = within(self.start, stuck.then_some(now), async {
                    match writing.as_mut().as_pin_mut() {
                        Some(writing) => writing.await,
                        None => pending().await,
                    }
                }) => {
                    let Some(written) = written else {
                        if over(look(&notes).stuck_at(times.silent), self.start.elapsed()) {
                            return Err(End::Stuck);
                        }
                        continue;
                    };
                    free = Some(written?);
                    writing.set(None);
                    if let Some(key) = going.take() {
                        self.window.body_sent(key, self.start.elapsed());
                    }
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

    /// What a frame does. `going` is the record whose bytes are being written.
    fn frame(
        &mut self,
        frame: VaultToEdge<'_>,
        now: Duration,
        going: Option<Key>,
        port: &impl Port,
    ) -> Result<Option<Answer>, End> {
        let (delivery_id, account) = match frame {
            VaultToEdge::Ack(ack) => (ack.delivery_id, ack.account.0),
            VaultToEdge::Nack(nack) => (nack.delivery_id, nack.account.0),
            VaultToEdge::KeyBundle(bundle) => {
                port.key_bundle(bundle.signed);
                return Ok(None);
            }
            VaultToEdge::Pong => return Ok(None),
            VaultToEdge::Welcome(_) => return Err(End::SecondWelcome),
        };
        let key = Key {
            delivery_id,
            account,
        };
        // Before the window hears of it: the vault cannot have the whole record, so nothing may be deleted.
        if going == Some(key) {
            return Err(End::EarlyAnswer);
        }
        // `code` has no meaning yet: every one is "try later" (SCR-043, sentence 7).
        let answer = if let VaultToEdge::Nack(nack) = frame {
            self.window.nack(key, nack.retry_after_s, now)
        } else {
            self.window.ack(key)
        };
        if answer == Answer::Delivered {
            port.delivered(key);
        }
        Ok(Some(answer))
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

impl<W> Watched<'_, W> {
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

/// Writes one record, or a `Ping` if there is none, and gives the writing half back.
async fn write<'a, W: AsyncWrite + Unpin + Send>(
    port: &impl Port,
    record: Option<Key>,
    mut output: Watched<'a, W>,
) -> Result<Watched<'a, W>, End> {
    output.record = record.is_some();
    if let Some(key) = record {
        let written = port.deliver(key, &mut output).await;
        written.map_err(|not_whole| match not_whole {
            NotWhole::Stream => End::Closed,
            NotWhole::Record => End::Unfinished,
        })?;
    } else {
        let mut ping = Vec::new();
        // It has no fields, so it is never refused.
        EdgeToVault::Ping.write(&mut ping).map_err(End::Refused)?;
        output.write_all(&ping).await.map_err(|_| End::Closed)?;
    }
    output.flush().await.map_err(|_| End::Closed)?;
    Ok(output)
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
