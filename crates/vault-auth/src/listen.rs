//! The listener for `vault-core` (SCR-064, decision 4): one question at a time on a connection, one answer to each, and
//! never a word that nobody has asked for.

use std::io;
use std::pin::pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use inkfold_evp::{Budget, CoreToAuth};
use inkfold_obs::warn;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::select;
use tokio::sync::{Semaphore, watch};
use tokio::time::{sleep, timeout};
use zeroize::Zeroizing;

use crate::answers::Answers;
use crate::seldom::Seldom;

/// The wait after an `accept` that failed, which is mostly for want of a file descriptor.
const ACCEPT_PAUSE: Duration = Duration::from_secs(1);

/// Every limit that the caller chooses. There is no default for any of them.
#[derive(Clone, Copy)]
pub struct Settings {
    /// The UID of `vault-core`, the only one that is served.
    pub uid: u32,
    /// The most open connections.
    pub connections: u32,
    /// For the first byte of the next question. `vault-core` must close an idle connection sooner than this.
    pub idle: Duration,
    /// For the rest of a question.
    pub frame: Duration,
    /// For writing an answer.
    pub answer: Duration,
}

/// Serves until `quit` ends. Then it closes every connection that waits for a question, and returns when each question
/// that was read whole has its answer, however long that takes.
pub async fn listen(
    listener: UnixListener,
    answers: Arc<Answers>,
    settings: Settings,
    quit: impl Future<Output = ()>,
) {
    let open = Arc::new(Semaphore::new(settings.connections as usize));
    let quitting = watch::Sender::new(false);
    let mut refused = Seldom::default();
    let mut refuse = |uid: Option<u32>, reason: &'static str| {
        if let Some(left_out) = refused.line(Instant::now()) {
            // A caller that the kernel does not name gets the number that no user can have.
            let uid = uid.unwrap_or(u32::MAX);
            warn!("refused", uid = uid, reason = reason, left_out = left_out);
        }
    };
    let mut quit = pin!(quit);
    loop {
        let (stream, uid) = select! {
            biased;
            () = &mut quit => break,
            accepted = accept(&listener) => accepted,
        };
        // Before a byte is read. Dropping the stream closes it without a word.
        if uid != Some(settings.uid) {
            refuse(uid, "unknown caller");
            continue;
        }
        let Ok(place) = Arc::clone(&open).try_acquire_owned() else {
            refuse(uid, "too many connections");
            continue;
        };
        let (answers, quitting) = (Arc::clone(&answers), quitting.subscribe());
        tokio::spawn(async move {
            converse(stream, &answers, &settings, quitting).await;
            drop(place);
        });
    }
    drop(listener);
    quitting.send_replace(true);
    // Every place is free once every connection is closed.
    open.acquire_many(settings.connections).await.ok();
}

/// The next connection, and the UID of its peer if the kernel gave one.
async fn accept(listener: &UnixListener) -> (UnixStream, Option<u32>) {
    loop {
        if let Ok((stream, _)) = listener.accept().await {
            let uid = stream.peer_cred().ok().map(|peer| peer.uid());
            return (stream, uid);
        }
        warn!("accept failed");
        sleep(ACCEPT_PAUSE).await;
    }
}

/// Reads no question before the answer to the last one is written. Bytes that come early wait unread.
async fn converse(
    mut stream: UnixStream,
    answers: &Answers,
    settings: &Settings,
    mut quitting: watch::Receiver<bool>,
) {
    loop {
        let question = select! {
            biased;
            _ = quitting.wait_for(|quitting| *quitting) => return,
            question = next(&mut stream, settings) => question,
        };
        let Ok(question) = question else { return };
        let Some(answer) = answers.answer(question).await else {
            return;
        };
        let written = timeout(settings.answer, stream.write_all(&answer));
        if !matches!(written.await, Ok(Ok(()))) {
            return;
        }
    }
}

/// The next question. Any error closes the connection without an answer.
async fn next(stream: &mut UnixStream, settings: &Settings) -> io::Result<CoreToAuth> {
    let mut bytes = Zeroizing::new([0; CoreToAuth::LARGEST_FRAME]);
    timeout(settings.idle, stream.read_exact(&mut bytes[..1])).await??;
    timeout(settings.frame, rest(stream, &mut bytes)).await?
}

/// Reads to the end of the frame and no byte of the next one.
async fn rest(
    stream: &mut UnixStream,
    bytes: &mut [u8; CoreToAuth::LARGEST_FRAME],
) -> io::Result<CoreToAuth> {
    let broken = || io::Error::from(io::ErrorKind::InvalidData);
    let mut budget = Budget::new(CoreToAuth::LARGEST_FRAME);
    let mut have = 1;
    // `len`, then the type with it, then the body: a wrong header is refused before more is read.
    for part in 0..3 {
        let whole = match part {
            0 => 4,
            1 => 5,
            _ => 4 + u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize,
        };
        let missing = bytes.get_mut(have..whole).ok_or_else(broken)?;
        stream.read_exact(missing).await?;
        have = whole;
        let read = CoreToAuth::read(&bytes[..have], &mut budget);
        if let Some((question, _)) = read.map_err(|_| broken())? {
            return Ok(question);
        }
    }
    Err(broken())
}
