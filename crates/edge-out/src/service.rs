//! The service of `edge-out` (card T24c2, SCR-005 sections 2 and 6, SCR-126): one connection to `edge-spool`, every
//! frame answered through [`Taker`] in the order read, and the final codes repeated.
//!
//! **One thread decides.** It owns the `Taker` and makes every call that can sync. The tasks read and write beside it,
//! so a body that is judged holds neither up. Each connection has a number: what the thread returns for a number that
//! is not the present one is thrown away, and so are the frames of it that wait (SCR-126, change 5).
//!
//! There is no log line here: the events go to the caller. No type here has a `Debug` or a `Display` (INV-7).

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use inkfold_evp::{Budget, EdgeToVault, OutStatus, VaultToEdge};
use inkfold_mta::store::Store;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc::{
    Receiver, Sender, UnboundedReceiver, UnboundedSender, channel, unbounded_channel,
};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, interval_at, sleep};

use crate::accept::{Checks, Daily, Fault, Keys, Taken, Taker};

#[cfg(test)]
mod tests;

/// The wait between two connections (SCR-005, section 2).
pub const RECONNECT: Duration = Duration::from_secs(5);
/// Frames that are read and wait for the deciding thread. At the bound nothing more is read.
pub const READ_AHEAD: usize = 4;
/// The bytes of the largest frame that `edge-spool` passes on: a `SubmitPiece` of 65,536 bytes.
const FRAME: usize = 65_544;
/// How often the final codes are looked at when nothing asks for it.
const FINALS: Duration = Duration::from_secs(60);
/// How often the store removes what is old.
const REMOVE_OLD: Duration = Duration::from_secs(600);

/// What the caller is told.
pub enum Event {
    Connected,
    Closed,
    /// A message was stored, whether or not its connection still stands: for the attempts.
    Accepted(Taken),
}

/// The ports of [`Taker`]. They are called on the deciding thread and may block there.
pub struct Ports {
    pub keys: Box<dyn Keys + Send + Sync>,
    pub daily: Box<dyn Daily + Send + Sync>,
    pub checks: Box<dyn Checks + Send + Sync>,
}

/// The store has stopped: the caller drops it and opens it again, or exits.
pub struct Stopped;

/// Work for the deciding thread, done in this order.
enum Job {
    /// A new connection, with its number.
    Connected(u64),
    /// A whole frame of that connection. The permit is its place among the [`READ_AHEAD`].
    Frame(u64, Vec<u8>, OwnedSemaphorePermit),
    Finals,
    RemoveOld,
}

/// What the deciding thread returns.
struct Said {
    connection: u64,
    /// Whole frames, in the order to be written.
    bytes: Vec<u8>,
    accepted: Option<Taken>,
    then: Then,
}

enum Then {
    GoOn,
    Close,
    Stop,
}

/// Is an answer, or a frame, of the connection `of` for the present one? `live` is 0 while there is none.
fn present(of: u64, live: u64) -> bool {
    of == live
}

/// Zeroes the present connection when [`serve`] is dropped, so that the thread handles nothing more.
struct Live(Arc<AtomicU64>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.store(0, Ordering::SeqCst);
    }
}

/// Serves until the store has stopped. `connect` opens one connection; `now` is seconds since 1970 UTC; `ended` is
/// woken, by `notify_one`, when a message got its end.
///
/// A dropped future leaves the thread to end what it is handling; it then drops its hold on the store.
pub async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send>(
    store: Arc<Store>,
    ports: Ports,
    connect: impl AsyncFn() -> io::Result<S>,
    now: impl Fn() -> u64 + Send + Sync + 'static,
    ended: Arc<Notify>,
    event: impl Fn(Event),
) -> Stopped {
    let (jobs, queue) = unbounded_channel();
    // A write that stalls stops the deciding: at most one result waits behind the one that is being written.
    let (say, mut said) = channel(1);
    let live = Live(Arc::new(AtomicU64::new(0)));
    let present_one = Arc::clone(&live.0);
    thread::spawn(move || {
        let last = decide(&store, &ports, &now, &present_one, queue, &say);
        // The caller opens the store again: this hold on it is given up before the caller hears.
        drop(store);
        if let Some(last) = last {
            say.blocking_send(last).ok();
        }
    });
    let slots = Arc::new(Semaphore::new(READ_AHEAD));
    let connections = async {
        for connection in 1_u64.. {
            let stream = tokio::select! {
                stream = connect() => stream,
                _ = pass(&mut said, None::<&mut S>, &live.0, &event) => return,
            };
            if let Ok(stream) = stream {
                live.0.store(connection, Ordering::SeqCst);
                // A thread that has ended is heard of in `pass`.
                jobs.send(Job::Connected(connection)).ok();
                event(Event::Connected);
                let (mut from, mut to) = tokio::io::split(stream);
                let stopped = tokio::select! {
                    biased;
                    stopped = pass(&mut said, Some(&mut to), &live.0, &event) => stopped,
                    () = reading(&mut from, &jobs, &slots, connection) => false,
                };
                live.0.store(0, Ordering::SeqCst);
                event(Event::Closed);
                if stopped {
                    return;
                }
            }
            tokio::select! {
                () = sleep(RECONNECT) => {}
                _ = pass(&mut said, None::<&mut S>, &live.0, &event) => return,
            }
        }
    };
    tokio::select! {
        () = connections => {}
        () = ticks(&jobs, &ended) => {}
    }
    Stopped
}

/// Writes what the thread returns for the present connection. `true`: the store has stopped. `false`: the
/// connection `to` is to be closed, which without a `to` is never said.
async fn pass<W: AsyncWrite + Unpin>(
    said: &mut Receiver<Said>,
    mut to: Option<&mut W>,
    live: &AtomicU64,
    event: &impl Fn(Event),
) -> bool {
    loop {
        let Some(one) = said.recv().await else {
            return true;
        };
        if let Some(taken) = one.accepted {
            event(Event::Accepted(taken));
        }
        let mut close = false;
        if let Some(to) = to.as_mut()
            && present(one.connection, live.load(Ordering::SeqCst))
        {
            let written = async {
                to.write_all(&one.bytes).await?;
                to.flush().await
            };
            close = written.await.is_err() || matches!(one.then, Then::Close);
        }
        if matches!(one.then, Then::Stop) {
            return true;
        }
        if close {
            return false;
        }
    }
}

/// Reads frames and queues them, until the connection ends or a frame is broken.
async fn reading<R: AsyncRead + Unpin>(
    from: &mut R,
    jobs: &UnboundedSender<Job>,
    slots: &Arc<Semaphore>,
    connection: u64,
) {
    // The semaphore is never closed.
    while let Ok(slot) = Arc::clone(slots).acquire_owned().await {
        let Some(frame) = next(from).await else {
            return;
        };
        jobs.send(Job::Frame(connection, frame, slot)).ok();
    }
}

/// The bytes of the next whole frame; `None` at the end, at an error, and for a frame that is broken or too large.
async fn next<R: AsyncRead + Unpin>(from: &mut R) -> Option<Vec<u8>> {
    // The length and the type: no frame is shorter.
    let mut frame = vec![0; 5];
    from.read_exact(&mut frame).await.ok()?;
    let mut budget = Budget::new(FRAME);
    if VaultToEdge::read(&frame, &mut budget).ok()?.is_none() {
        // The length is within the budget, or the call above has refused it.
        let (len, _) = frame.split_first_chunk()?;
        let whole = 4 + usize::try_from(u32::from_be_bytes(*len)).ok()?;
        frame.resize(whole, 0);
        from.read_exact(frame.get_mut(5..)?).await.ok()?;
        VaultToEdge::read(&frame, &mut budget).ok()??;
    }
    Some(frame)
}

/// Asks the thread for the final codes and for the removal of what is old. It never ends.
async fn ticks(jobs: &UnboundedSender<Job>, ended: &Notify) {
    let mut finals = interval_at(Instant::now() + FINALS, FINALS);
    let mut old = interval_at(Instant::now() + REMOVE_OLD, REMOVE_OLD);
    loop {
        let job = tokio::select! {
            () = ended.notified() => Job::Finals,
            _ = finals.tick() => Job::Finals,
            _ = old.tick() => Job::RemoveOld,
        };
        jobs.send(job).ok();
    }
}

/// The deciding thread. Gives what is still to be said when the store has stopped, and `None` when [`serve`] is gone.
fn decide(
    store: &Store,
    ports: &Ports,
    now: &impl Fn() -> u64,
    live: &AtomicU64,
    mut jobs: UnboundedReceiver<Job>,
    say: &Sender<Said>,
) -> Option<Said> {
    let mut taker = Taker::new(store, &*ports.keys, &*ports.daily, &*ports.checks);
    // The connection that `taker` knows of.
    let mut serving = 0;
    let said = |connection, bytes, accepted, then| Said {
        connection,
        bytes,
        accepted,
        then,
    };
    while let Some(job) = jobs.blocking_recv() {
        let result = match job {
            Job::Connected(connection) => {
                serving = connection;
                taker.connected().and_then(|hello| {
                    let mut bytes = Vec::new();
                    // Writing an `OutStore` cannot fail.
                    EdgeToVault::OutStore(hello).write(&mut bytes).ok();
                    say.blocking_send(said(serving, bytes, None, Then::GoOn))
                        .ok();
                    Ok((taker.finals(now())?, None))
                })
            }
            Job::Frame(connection, bytes, slot) => {
                drop(slot);
                if connection != serving || !present(connection, live.load(Ordering::SeqCst)) {
                    continue;
                }
                frame(&mut taker, &bytes, now())
            }
            // For a connection that has closed, `pass` throws the codes away, and `connected` forgets them.
            Job::Finals => taker.finals(now()).map(|codes| (codes, None)),
            Job::RemoveOld => match store.remove_old(now()) {
                Ok(()) => continue,
                Err(_) => Err(Fault::Stopped(Vec::new())),
            },
        };
        match result {
            Ok((codes, accepted)) => {
                say.blocking_send(said(serving, statuses(codes), accepted, Then::GoOn))
                    .ok();
            }
            Err(Fault::Pipe) => {
                say.blocking_send(said(serving, Vec::new(), None, Then::Close))
                    .ok();
                // The frames of it that wait are not handled.
                serving = 0;
            }
            Err(Fault::Stopped(codes)) => {
                return Some(said(serving, statuses(codes), None, Then::Stop));
            }
        }
    }
    None
}

/// One frame through the `Taker`; behind an `OutDone` the next final codes.
fn frame(
    taker: &mut Taker<'_>,
    bytes: &[u8],
    now: u64,
) -> Result<(Vec<OutStatus>, Option<Taken>), Fault> {
    // `next` has read these bytes, so this cannot fail.
    let Ok(Some((frame, _))) = VaultToEdge::read(bytes, &mut Budget::new(FRAME)) else {
        return Err(Fault::Pipe);
    };
    let mut handled = taker.handle(&frame, now)?;
    if matches!(frame, VaultToEdge::OutDone(_)) {
        handled.say.extend(taker.finals(now)?);
    }
    Ok((handled.say, handled.accepted))
}

fn statuses(codes: Vec<OutStatus>) -> Vec<u8> {
    let mut bytes = Vec::new();
    for status in codes {
        // The `Taker` makes no code that cannot be written: a `Send` has the `ask` of a frame, which is not 0.
        EdgeToVault::OutStatus(status).write(&mut bytes).ok();
    }
    bytes
}
