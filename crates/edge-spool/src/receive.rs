//! The listener for `edge-smtpd` (SCR-051, Part 3; SCR-107, R2): one message for each connection, handed over here or
//! staged in [`staging`]. The first frame says which. It says `Stored` for one reason only, that the commit has
//! succeeded. It does not bind the socket, choose the runtime or end the process.
//!
//! Every call into the spool blocks, so each message lives and dies on a thread of its own, and the task of the
//! connection waits for one result before it reads the next frame.

use std::io::{self, ErrorKind};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::Duration;

use inkfold_evp::{
    Budget, CONNECTION_BUDGET, Order, SessionToSpool, SpoolRefusal, SpoolToSession, Verdict,
    begins_staging,
};
use inkfold_obs::warn;
use inkfold_spool::{Error, VspHeader};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy, sink};
use tokio::net::{UnixListener, UnixStream};
use tokio::select;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

use crate::staging::{self, Stages, Staging};
use crate::stop::Stop;
use crate::store::{Store, header};

/// The wait after an `accept` that failed, as in `edge-smtpd`.
const ACCEPT_PAUSE: Duration = Duration::from_secs(1);

/// Every limit that the caller chooses. This crate has no default for any of them.
pub struct Settings {
    /// The UID of `edge-smtpd`, the only one that may connect.
    pub uid: u32,
    /// The most open connections of each kind, hand-over and staging, so twice as many in all (SCR-107, R2.8). Not
    /// below the sessions of B5.1, min(300, 20 + N).
    pub connections: u32,
    /// For each next whole frame, the first one included. It runs only while the listener waits for bytes. On a
    /// staging connection, for a frame that has begun, in either direction.
    pub frame: Duration,
    /// From the first `Record` to `Commit`. It runs also while the spool works.
    pub message: Duration,
    /// For writing an answer, and for everything that is left after the spool has stopped.
    pub answer: Duration,
    /// For the session to close after its answer.
    pub close: Duration,
    /// On a staging connection, for the next frame to begin (SCR-107, R2.7).
    pub between: Duration,
}

/// Why [`listen`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// The spool has stopped. The caller ends the process with [`crate::stop::end_process`].
    Stopped,
    /// The caller asked for it.
    Quit,
}

/// A bound listener. The tests put one in its place that names other peers, or that fails.
pub trait Listener {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// The next connection, and the UID of its peer if the kernel gave one.
    fn accept(&mut self) -> impl Future<Output = io::Result<(Self::Stream, Option<u32>)>> + Send;
}

impl Listener for UnixListener {
    type Stream = UnixStream;

    async fn accept(&mut self) -> io::Result<(UnixStream, Option<u32>)> {
        let (stream, _) = UnixListener::accept(self).await?;
        let uid = stream.peer_cred().ok().map(|peer| peer.uid());
        Ok((stream, uid))
    }
}

pub type Work = Box<dyn FnOnce() + Send>;

/// What one connection counts for: a place of its kind and one of the sum, given back in this order.
pub type Place = (OwnedSemaphorePermit, OwnedSemaphorePermit);

/// What the listener needs to keep the two kinds of connection apart, and to serve the staging ones.
struct Kinds {
    staging: Staging,
    /// The places of each kind.
    handing_over: Arc<Semaphore>,
    staging_places: Arc<Semaphore>,
    refused: Mutex<Refused>,
}

impl Kinds {
    fn refuse(&self, uid: Option<u32>, reason: &'static str) {
        let mut refused = self.refused.lock().unwrap_or_else(PoisonError::into_inner);
        refused.log(uid, reason);
    }
}

/// What all connections share.
struct Shared<S> {
    store: Arc<S>,
    settings: Settings,
    stop: Stop,
    /// Runs the work on a new thread. A value, because no test can make the system refuse a thread.
    spawn: fn(Work) -> io::Result<()>,
}

fn on_a_thread(work: Work) -> io::Result<()> {
    // Not `spawn_blocking`: it panics when there is no thread, and the end of the runtime waits for it.
    thread::Builder::new().spawn(work).map(|_| ())
}

/// Takes messages until the spool stops or `quit` ends. After a planned stop it waits for the commits that run,
/// however long they take. After a stop of the spool it returns at the latest one `answer` later, and drops every
/// connection that is left. If this is dropped, every message without its `Commit` is undone.
pub async fn listen<L: Listener, S: Store + Stages>(
    mut listener: L,
    store: Arc<S>,
    settings: Settings,
    stop: Stop,
    quit: impl Future<Output = ()>,
) -> Ended {
    let kind = settings.connections as usize;
    let limit = settings.connections.saturating_mul(2);
    let answer = settings.answer;
    let kinds = Arc::new(Kinds {
        staging: store.staging(),
        handing_over: Arc::new(Semaphore::new(kind)),
        staging_places: Arc::new(Semaphore::new(kind)),
        refused: Mutex::default(),
    });
    let shared = Arc::new(Shared {
        store,
        settings,
        stop: stop.clone(),
        spawn: on_a_thread,
    });
    let open = Arc::new(Semaphore::new(limit as usize));
    let quitting = watch::Sender::new(false);
    let mut connections = JoinSet::new();
    let mut quit = pin!(quit);
    loop {
        let (stream, uid) = select! {
            biased;
            () = stop.raised() => break,
            () = &mut quit => {
                quitting.send_replace(true);
                break;
            }
            accepted = next(&mut listener) => accepted,
        };
        while connections.try_join_next().is_some() {}
        if uid != Some(shared.settings.uid) {
            kinds.refuse(uid, "unknown caller");
            continue;
        }
        let Ok(place) = Arc::clone(&open).try_acquire_owned() else {
            kinds.refuse(uid, "too many connections");
            continue;
        };
        connections.spawn(converse(
            Arc::clone(&shared),
            Arc::clone(&kinds),
            stream,
            quitting.subscribe(),
            place,
            uid,
        ));
    }
    drop(listener);
    // All places are free when every connection is closed and its message stored or undone.
    select! {
        biased;
        () = stop.raised() => {}
        _ = open.acquire_many(limit) => {
            // A thread raises the stop before it gives its place back.
            if !stop.is_raised() {
                return Ended::Quit;
            }
        }
    }
    timeout(answer, open.acquire_many(limit)).await.ok();
    connections.shutdown().await;
    Ended::Stopped
}

async fn next<L: Listener>(listener: &mut L) -> (L::Stream, Option<u32>) {
    loop {
        match listener.accept().await {
            Ok(accepted) => return accepted,
            // One connection has failed. A pause would let its peer hold up all the others.
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionAborted
                        | ErrorKind::ConnectionReset
                        | ErrorKind::Interrupted
                ) => {}
            Err(_) => {
                warn!("accept failed");
                sleep(ACCEPT_PAUSE).await;
            }
        }
    }
}

/// Writes at most one line a second for refused connections and counts the rest.
#[derive(Default)]
struct Refused {
    last: Option<Instant>,
    left_out: u64,
}

impl Refused {
    fn log(&mut self, uid: Option<u32>, reason: &'static str) {
        if self
            .last
            .is_some_and(|last| last.elapsed() < Duration::from_secs(1))
        {
            self.left_out = self.left_out.saturating_add(1);
            return;
        }
        self.last = Some(Instant::now());
        let left_out = std::mem::take(&mut self.left_out);
        match uid {
            Some(uid) => warn!("refused", uid = uid, reason = reason, left_out = left_out),
            None => warn!(
                "refused",
                uid = "none",
                reason = reason,
                left_out = left_out
            ),
        }
    }
}

/// Serves one connection. `sum` is its place among all, `uid` that of its peer. The stream is closed before a place is
/// given back.
async fn converse<S: Store>(
    shared: Arc<Shared<S>>,
    kinds: Arc<Kinds>,
    mut stream: impl AsyncRead + AsyncWrite + Unpin + Send,
    mut quitting: watch::Receiver<bool>,
    sum: OwnedSemaphorePermit,
    uid: Option<u32>,
) {
    // The first frame has one time for all of it.
    let by = Instant::now() + shared.settings.frame;
    let header = select! {
        biased;
        () = shared.stop.raised() => None,
        _ = quitting.wait_for(|quitting| *quitting) => None,
        header = timeout(shared.settings.frame, first_header(&mut stream)) => header.ok().flatten(),
    };
    let Some(header) = header else {
        drop(stream);
        return;
    };
    let staged = <[u8; 5]>::try_from(&*header).is_ok_and(begins_staging);
    let kind = if staged {
        &kinds.staging_places
    } else {
        &kinds.handing_over
    };
    // Four bytes have a `len` that no frame may have: no kind, and the reader closes.
    let kind = (header.len() == 5).then(|| Arc::clone(kind).try_acquire_owned());
    let Ok(kind) = kind.transpose() else {
        kinds.refuse(uid, "too many connections");
        drop(stream);
        return;
    };
    match kind {
        Some(kind) if staged => {
            let place = Arc::new((kind, sum));
            let code = staging::converse(
                &kinds.staging,
                &shared.settings,
                shared.spawn,
                &shared.stop,
                quitting,
                &mut stream,
                &place,
                (header, by),
            )
            .await;
            if let Some(code) = code {
                // The bytes of this `Refused` are those of the hand-over (SCR-107, R2).
                reply(&shared, &mut stream, SpoolToSession::Refused(code)).await;
            }
            drop(stream);
            drop(place);
        }
        kind => {
            // Without a kind the reader closes at once.
            let place = Arc::new((kind, sum));
            let mut reader = Reader::new();
            reader.first_by = Some(by);
            // The reader gets the header again, so it judges every byte of the frame.
            let mut all = AsyncReadExt::chain(&header[..], &mut stream);
            let answer = receive(&shared, &mut all, reader, quitting, &place).await;
            if let Some(answer) = answer {
                reply(&shared, &mut stream, answer).await;
            }
            drop(stream);
            drop(place);
        }
    }
}

/// The first bytes of a connection: five, which say its kind, or four if their `len` is one that no frame may have.
async fn first_header(stream: &mut (impl AsyncRead + Unpin + Send)) -> Option<Vec<u8>> {
    let mut header = vec![0; 4];
    stream.read_exact(&mut header).await.ok()?;
    if SessionToSpool::read(&header, &mut Budget::new(CONNECTION_BUDGET)).is_ok() {
        header.push(0);
        stream.read_exact(&mut header[4..]).await.ok()?;
    }
    Some(header)
}

/// Sends the one answer, and waits for the session to close.
async fn reply<S: Store>(
    shared: &Shared<S>,
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin + Send),
    answer: SpoolToSession,
) {
    let mut bytes = Vec::with_capacity(SpoolToSession::LARGEST_FRAME);
    if answer.write(&mut bytes).is_err() {
        return;
    }
    let written = timeout(shared.settings.answer, async {
        stream.write_all(&bytes).await?;
        stream.flush().await
    });
    if !matches!(written.await, Ok(Ok(()))) {
        return;
    }
    // A stream shows its end only to a reader, so what still comes is read and thrown away.
    let mut nowhere = sink();
    select! {
        biased;
        () = shared.stop.raised() => {}
        _ = timeout(shared.settings.close, copy(stream, &mut nowhere)) => {}
    }
}

/// Takes one message. `None` closes without an answer. The message is stored, undone or in the hands of a stopped
/// spool when this returns.
async fn receive<S: Store, P: Send + Sync + 'static>(
    shared: &Shared<S>,
    stream: &mut (impl AsyncRead + Unpin + Send),
    mut reader: Reader,
    mut quitting: watch::Receiver<bool>,
    place: &Arc<P>,
) -> Option<SpoolToSession> {
    let failed = Some(SpoolToSession::Refused(SpoolRefusal::Failed));
    // The thread of the message, and when its first `Record` was there.
    let mut message: Option<(Keeper, Instant)> = None;
    loop {
        let left = message.as_ref().map_or(Duration::MAX, |(_, began)| {
            shared.settings.message.saturating_sub(began.elapsed())
        });
        let read = async {
            // Not only as a timer: a session whose bytes are always there would pass one for ever.
            if left.is_zero() {
                return Read::Close;
            }
            // The first frame's time began with the connection.
            let frame = match (&message, reader.first_by) {
                (None, Some(by)) => by.saturating_duration_since(Instant::now()),
                _ => shared.settings.frame,
            };
            let read = timeout(left.min(frame), reader.next(stream));
            read.await.unwrap_or(Read::Close)
        };
        let read = select! {
            biased;
            // The undo may hang, so nobody waits for it.
            () = shared.stop.raised() => return message.and(failed),
            _ = quitting.wait_for(|quitting| *quitting) => Read::Close,
            read = read => read,
        };
        let (step, answer) = match read {
            Read::Step(step) => (Some(step), None),
            Read::Refuse(code) => (None, Some(SpoolToSession::Refused(code))),
            Read::Close => (None, None),
        };
        let Some(step) = step else {
            if let Some((keeper, _)) = message {
                keeper.undo(&shared.stop).await;
            }
            return answer;
        };
        let last = matches!(step, Step::Commit);
        let keeper = match &message {
            Some((keeper, _)) => keeper,
            None => match Keeper::start(shared, place) {
                Ok(keeper) => &message.insert((keeper, Instant::now())).0,
                Err(_) => return failed,
            },
        };
        match keeper.take(step, std::mem::take(&mut reader.frame)).await {
            Ok(_) if last => return Some(SpoolToSession::Stored),
            Ok(frame) => reader.frame = frame,
            Err(code) => return Some(SpoolToSession::Refused(code)),
        }
    }
}

enum Read {
    Step(Step),
    Refuse(SpoolRefusal),
    Close,
}

/// What the thread does with a frame. It holds no bytes of a piece.
enum Step {
    Create(VspHeader),
    /// The piece is the end of the frame, from here on.
    Write(usize),
    Finish([u8; 64]),
    Commit,
}

struct Reader {
    /// One for all frames of the connection.
    budget: Budget,
    order: Order,
    /// The frame that is being read. It comes back from the thread, so that a piece is there once.
    frame: Vec<u8>,
    /// When the first frame has to be whole, if its time began before the reader.
    first_by: Option<Instant>,
}

impl Reader {
    fn new() -> Self {
        Self {
            budget: Budget::new(CONNECTION_BUDGET),
            order: Order::new(),
            frame: Vec::new(),
            first_by: None,
        }
    }

    /// Reads one whole frame and no byte of the next one.
    async fn next(&mut self, stream: &mut (impl AsyncRead + Unpin + Send)) -> Read {
        self.frame.clear();
        let mut whole = 4;
        loop {
            let have = self.frame.len();
            // Exactly, or the buffer doubles past the largest frame.
            self.frame.reserve_exact(whole - have);
            self.frame.resize(whole, 0);
            if stream.read_exact(&mut self.frame[have..]).await.is_err() {
                return Read::Close;
            }
            match SessionToSpool::read(&self.frame, &mut self.budget) {
                Ok(Some((frame, _))) => {
                    return match self.order.next(&frame) {
                        Verdict::GoOn => Read::Step(step(&frame, whole)),
                        Verdict::Close => Read::Close,
                        Verdict::Refuse(code) => Read::Refuse(code),
                    };
                }
                // First `len`, then the type with it: only a header that was accepted makes the buffer grow.
                Ok(None) => {
                    whole = match *self.frame {
                        [a, b, c, d, _] => 4 + u32::from_be_bytes([a, b, c, d]) as usize,
                        _ => 5,
                    };
                }
                Err(_) => return Read::Close,
            }
        }
    }
}

/// `whole` is the length of the frame.
fn step(frame: &SessionToSpool<'_>, whole: usize) -> Step {
    match frame {
        SessionToSpool::Record(record) => Step::Create(header(record)),
        SessionToSpool::Piece(piece) => Step::Write(whole - piece.bytes.len()),
        SessionToSpool::EdgeSig(sig) => {
            let mut edge_sig = [0; 64];
            edge_sig.copy_from_slice(sig.edge_sig.as_flattened());
            Step::Finish(edge_sig)
        }
        SessionToSpool::Commit => Step::Commit,
    }
}

struct Job {
    step: Step,
    frame: Vec<u8>,
    /// Gives the frame back.
    done: oneshot::Sender<Result<Vec<u8>, SpoolRefusal>>,
}

/// The task's end of the thread that has the message. Dropping it undoes the message, unless its commit has begun.
struct Keeper {
    jobs: mpsc::Sender<Job>,
    /// Ends when the message is stored or undone.
    ended: oneshot::Receiver<()>,
}

impl Keeper {
    fn start<S: Store, P: Send + Sync + 'static>(
        shared: &Shared<S>,
        place: &Arc<P>,
    ) -> io::Result<Self> {
        let (jobs, work) = mpsc::channel();
        let (ending, ended) = oneshot::channel();
        let store = Arc::clone(&shared.store);
        let stop = shared.stop.clone();
        let place = Arc::clone(place);
        (shared.spawn)(Box::new(move || {
            // After a panic nobody knows the state of the spool, so that is a stop.
            let stopped = catch_unwind(AssertUnwindSafe(|| keep(&*store, &work))).unwrap_or(true);
            // The session is told before the stop, so that its answer is about its own message.
            drop(ending);
            if stopped {
                stop.raise();
            }
            drop(place);
        }))?;
        Ok(Self { jobs, ended })
    }

    async fn take(&self, step: Step, frame: Vec<u8>) -> Result<Vec<u8>, SpoolRefusal> {
        let (done, result) = oneshot::channel();
        // If the thread is gone, `done` goes with the job, and the result says so.
        self.jobs.send(Job { step, frame, done }).ok();
        result.await.unwrap_or(Err(SpoolRefusal::Failed))
    }

    /// Returns when the message is undone, or can not be because the spool has stopped.
    async fn undo(self, stop: &Stop) {
        drop(self.jobs);
        select! {
            _ = self.ended => {}
            () = stop.raised() => {}
        }
    }
}

enum State<S: Store> {
    Message(S::Message),
    Record(S::Writer),
    Stored,
}

/// The life of one message, on its thread. Whether the spool has stopped, if the message was given up.
fn keep<S: Store>(store: &S, jobs: &mpsc::Receiver<Job>) -> bool {
    let mut state = State::<S>::Message(store.message());
    while let Ok(Job { step, frame, done }) = jobs.recv() {
        match advance(store, state, step, &frame) {
            Ok(next) => {
                done.send(Ok(frame)).ok();
                if matches!(next, State::Stored) {
                    return false;
                }
                state = next;
            }
            Err(error) => {
                // First: a full disk can be what stopped the spool, and then the code is 3.
                let stopped = matches!(error, Error::Stopped) || store.has_stopped();
                done.send(Err(if stopped {
                    SpoolRefusal::Failed
                } else {
                    code(&error)
                }))
                .ok();
                return stopped;
            }
        }
    }
    drop(state);
    // A removal that fails while a message is dropped stops the spool and tells nobody.
    store.has_stopped()
}

fn advance<S: Store>(
    store: &S,
    state: State<S>,
    step: Step,
    frame: &[u8],
) -> Result<State<S>, Error> {
    Ok(match (state, step) {
        (State::Message(message), Step::Create(header)) => {
            State::Record(store.create(message, &header)?)
        }
        (State::Record(writer), Step::Write(from)) => {
            State::Record(store.write(writer, &frame[from..])?)
        }
        (State::Record(writer), Step::Finish(edge_sig)) => {
            State::Message(store.finish(writer, &edge_sig)?)
        }
        (State::Message(message), Step::Commit) => {
            store.commit(message)?;
            State::Stored
        }
        // `Order` has let none of these through.
        _ => return Err(Error::BadRecord),
    })
}

/// The code of a failure, if the spool goes on.
fn code(error: &Error) -> SpoolRefusal {
    match error {
        Error::NoRoom => SpoolRefusal::NoRoom,
        Error::NameTaken => SpoolRefusal::NameInUse,
        Error::BadRecord => SpoolRefusal::BadRecord,
        _ => SpoolRefusal::Failed,
    }
}

#[cfg(test)]
pub(crate) mod tests;
