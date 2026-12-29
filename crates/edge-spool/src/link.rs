//! One connection to the vault, from bytes to the window (card T15d1; spec B5.3, SCR-036, SCR-043). The caller
//! brings a stream that is past its `Welcome`; the records and the bytes of `Deliver` are behind [`Port`].

use std::convert::Infallible;
use std::future::pending;
use std::pin::pin;
use std::time::Duration;

use inkfold_evp::{
    Answer, Budget, FrameError, Incoming, Key, LARGEST_FRAME, Offer, VaultToEdge, Window,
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ended {
    pub why: End,
    /// How many answers were for a record that was not in flight.
    pub not_in_flight: u64,
}

/// What outlives the connections.
pub struct Link {
    window: Window,
    capacity: usize,
    /// A record that the window had no memory for. It is offered again after the next event.
    kept: Option<Key>,
    /// The zero of the window's clock.
    start: Instant,
    /// How long a frame may take, from its first byte to its last.
    frame_wait: Duration,
}

impl Link {
    /// `capacity` and `seed` are those of [`Window::new`].
    pub fn new(capacity: usize, seed: u64, frame_wait: Duration) -> Self {
        Self {
            window: Window::new(capacity, seed),
            capacity,
            kept: None,
            start: Instant::now(),
            frame_wait,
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
        let (mut input, output) = io::split(stream);
        let mut incoming = Incoming::new();
        let mut buffer = [0; READ];
        // Either the writing half is free, or `writing` has it and `going` names the record.
        let mut free = Some(output);
        let mut going = None;
        let mut writing = pin!(None);
        loop {
            if let Some(key) = self.kept.take() {
                self.offer(key);
            }
            let mut wake = None;
            // Only when the writer is free: a record is in flight from its first byte (SCR-043, sentence 3).
            if let Some(output) = free.take() {
                let now = self.start.elapsed();
                going = self.window.send(now);
                if let Some(key) = going {
                    writing.set(Some(write(port, key, output)));
                } else {
                    free = Some(output);
                    wake = self.window.next_send(now);
                }
            }
            let room = self.kept.is_none() && self.window.len() < self.capacity;
            // From the first byte of the frame, so that bytes that drip in do not extend it.
            let stalled = incoming
                .began()
                .map(|began| began.saturating_add(self.frame_wait));
            select! {
                read = within(self.start, stalled, input.read(&mut buffer)) => {
                    let mut unread = match read {
                        Some(Ok(length @ 1..)) => buffer.get(..length).unwrap_or_default(),
                        Some(_) => return Err(End::Closed),
                        None => return Err(End::Stalled),
                    };
                    let now = self.start.elapsed();
                    while let Some(frame) = incoming
                        .next(&mut unread, now, &mut Budget::new(LARGEST_FRAME))
                        .map_err(End::Refused)?
                    {
                        if self.frame(frame, now, going, port)? == Some(Answer::NotInFlight) {
                            *not_in_flight = not_in_flight.saturating_add(1);
                        }
                    }
                }
                key = port.next(), if room => self.offer(key),
                written = async {
                    match writing.as_mut().as_pin_mut() {
                        Some(writing) => writing.await,
                        None => pending().await,
                    }
                } => {
                    free = Some(written?);
                    writing.set(None);
                    if let Some(key) = going.take() {
                        self.window.body_sent(key, self.start.elapsed());
                    }
                }
                _ = within(self.start, wake, pending::<()>()) => {}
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

/// Writes one record and gives the writing half back.
async fn write<W: AsyncWrite + Unpin + Send>(
    port: &impl Port,
    key: Key,
    mut output: W,
) -> Result<W, End> {
    let written = port.deliver(key, &mut output).await;
    written.map_err(|not_whole| match not_whole {
        NotWhole::Stream => End::Closed,
        NotWhole::Record => End::Unfinished,
    })?;
    output.flush().await.map_err(|_| End::Closed)?;
    Ok(output)
}

/// The one place that sets a timer. `None` if `work` was not done at `deadline`, counted from `start`. It gets
/// one try even when the deadline has passed. Without a deadline, or with one beyond the clock, it waits for ever.
async fn within<T>(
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
mod tests;
