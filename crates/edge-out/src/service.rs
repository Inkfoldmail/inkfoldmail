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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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

/// Why [`serve`] ended.
pub enum Ended {
    /// The store has stopped, or a port has panicked: the caller drops the store and opens it again, or exits.
    Stopped,
    /// No thread could be made. Nothing was connected and nothing said; the store is as it was.
    NoThread,
}

/// Work for the deciding thread, done in this order.
enum Job {
    /// A new connection, with its number.
    Connected(u64),
    /// A whole frame of that connection. The permit is its place among the [`READ_AHEAD`].
    Frame(u64, Vec<u8>, OwnedSemaphorePermit),
    Finals,
    RemoveOld,
}

/// Which jobs that are no frames wait already: at most one of each kind does.
#[derive(Default)]
struct Due {
    finals: AtomicBool,
    remove_old: AtomicBool,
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

/// Serves until the store has stopped, or not at all if no thread can be made. `connect` opens one connection; `now` is seconds since 1970 UTC; `ended` is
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
) -> Ended {
    let builder = thread::Builder::new();
    serve_on(builder, store, ports, connect, now, ended, event).await
}

/// [`serve`] with the thread to be made by `builder`.
async fn serve_on<S: AsyncRead + AsyncWrite + Unpin + Send>(
    builder: thread::Builder,
    store: Arc<Store>,
    ports: Ports,
    connect: impl AsyncFn() -> io::Result<S>,
    now: impl Fn() -> u64 + Send + Sync + 'static,
    ended: Arc<Notify>,
    event: impl Fn(Event),
) -> Ended {
    let (jobs, queue) = unbounded_channel();
    // A write that stalls stops the deciding: at most one result waits behind the one that is being written.
    let (say, mut said) = channel(1);
    let live = Arc::new(AtomicU64::new(0));
    let due = Arc::new(Due::default());
    let (present_one, waiting) = (Arc::clone(&live), Arc::clone(&due));
    let thread = builder.spawn(move || {
        // `decide` owns the store, so the hold on it is given up before the caller hears the end.
        if let Some(last) = decide(store, &ports, &now, &present_one, &waiting, queue, &say) {
            say.blocking_send(last).ok();
        }
    });
    if thread.is_err() {
        return Ended::NoThread;
    }
    let slots = Arc::new(Semaphore::new(READ_AHEAD));
    let connections = async {
        for connection in 1_u64.. {
            let stream = tokio::select! {
                stream = connect() => stream,
                _ = pass(&mut said, None::<&mut S>, &live, &event) => return,
            };
            if let Ok(stream) = stream {
                live.store(connection, Ordering::SeqCst);
                // A thread that has ended is heard of in `pass`.
                jobs.send(Job::Connected(connection)).ok();
                event(Event::Connected);
                let (mut from, mut to) = tokio::io::split(stream);
                let stopped = tokio::select! {
                    biased;
                    stopped = pass(&mut said, Some(&mut to), &live, &event) => stopped,
                    () = reading(&mut from, &jobs, &slots, connection) => false,
                };
                live.store(0, Ordering::SeqCst);
                event(Event::Closed);
                if stopped {
                    return;
                }
            }
            tokio::select! {
                () = sleep(RECONNECT) => {}
                _ = pass(&mut said, None::<&mut S>, &live, &event) => return,
            }
        }
    };
    tokio::select! {
        () = connections => {}
        () = ticks(&jobs, &due, &ended) => {}
    }
    Ended::Stopped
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
async fn ticks(jobs: &UnboundedSender<Job>, due: &Due, ended: &Notify) {
    let mut finals = interval_at(Instant::now() + FINALS, FINALS);
    let mut old = interval_at(Instant::now() + REMOVE_OLD, REMOVE_OLD);
    loop {
        let (waits, job) = tokio::select! {
            () = ended.notified() => (&due.finals, Job::Finals),
            _ = finals.tick() => (&due.finals, Job::Finals),
            _ = old.tick() => (&due.remove_old, Job::RemoveOld),
        };
        if !waits.swap(true, Ordering::SeqCst) {
            jobs.send(job).ok();
        }
    }
}

/// The deciding thread. Gives what is still to be said when the store has stopped, and `None` when [`serve`] is gone.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the hold on the store is to end with this call"
)]
fn decide(
    store: Arc<Store>,
    ports: &Ports,
    now: &impl Fn() -> u64,
    live: &AtomicU64,
    due: &Due,
    mut jobs: UnboundedReceiver<Job>,
    say: &Sender<Said>,
) -> Option<Said> {
    let mut taker = Taker::new(&store, &*ports.keys, &*ports.daily, &*ports.checks);
    // The connection that `taker` knows of.
    let mut serving = 0;
    let said = |connection, bytes, accepted, then| Said {
        connection,
        bytes,
        accepted,
        then,
    };
    while let Some(job) = jobs.blocking_recv() {
        // `serve` is gone: nothing that waits is done any more.
        if say.is_closed() {
            break;
        }
        let result = match job {
            Job::Connected(connection) => {
                if !present(connection, live.load(Ordering::SeqCst)) {
                    continue;
                }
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
            Job::Finals => {
                due.finals.store(false, Ordering::SeqCst);
                taker.finals(now()).map(|codes| (codes, None))
            }
            Job::RemoveOld => {
                due.remove_old.store(false, Ordering::SeqCst);
                match store.remove_old(now()) {
                    Ok(()) => continue,
                    Err(_) => Err(Fault::Stopped(Vec::new())),
                }
            }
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
