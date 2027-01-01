//! The pipe of outgoing mail between the link and `edge-out` (card T15i; SCR-005, sections 2 and 3; SCR-059, S5;
//! SCR-126). It holds at most one frame each way and looks into nothing but the size of a `Submit`, the length of a
//! piece, and the account and id that its own `Later` repeats. No line of it names a frame (INV-7).

use std::convert::Infallible;
use std::io::ErrorKind;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use inkfold_evp::{
    Budget, EdgeToVault, FrameError, LARGEST_PIECE, OutCode, OutStatus, Uuid, VaultToEdge,
};
use inkfold_obs::{info, warn};
use tokio::io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::select;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout_at};

/// The seconds of the pipe's own `Later` (section 2, *judgment* there).
pub const NO_CALLER: u64 = 60;
/// The largest frame of `edge-out` and for the vault, header included.
const LARGEST: usize = 48;
/// `len` and the type byte.
const HEADER: usize = 5;
const ACCEPT_PAUSE: Duration = Duration::from_secs(1);

/// What the pipe knows when a frame comes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Turn {
    /// `edge-out` is connected and has said its `OutStore`.
    said: bool,
    /// What is left of the open body; 0 if none is open.
    left: u32,
}

/// What a frame of the vault does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Does {
    Pass,
    /// The pipe's own `Later`, for this submission.
    Later([u8; 16], [u8; 16]),
    Drop,
}

/// Rows 7 to 12 of the card. `Err` is a fault of the vault.
fn from_vault(turn: &mut Turn, frame: &VaultToEdge<'_>) -> Result<Does, FrameError> {
    let passes = |passes| if passes { Does::Pass } else { Does::Drop };
    Ok(match frame {
        VaultToEdge::Submit(submit) if turn.said => {
            turn.left = submit.size;
            Does::Pass
        }
        VaultToEdge::Submit(submit) => {
            turn.left = 0;
            Does::Later(submit.submission_id, submit.account.0)
        }
        VaultToEdge::SubmitPiece(piece) => {
            let open = turn.left > 0;
            if open {
                let due = usize::try_from(turn.left)
                    .map_or(LARGEST_PIECE, |left| left.min(LARGEST_PIECE));
                if piece.bytes.len() != due {
                    return Err(FrameError::Length);
                }
                turn.left -= u32::try_from(due).map_err(|_| FrameError::Length)?;
            }
            passes(open)
        }
        VaultToEdge::SubmitStop => {
            let open = turn.left > 0;
            turn.left = 0;
            passes(open)
        }
        VaultToEdge::OutDone(_) => passes(turn.said),
        // The link gives no other.
        _ => return Err(FrameError::WrongDirection),
    })
}

/// Rows 5 and 6: `OutStore` once and first, then `OutStatus`. `Err` is a fault of `edge-out`.
fn from_caller(turn: &mut Turn, frame: &EdgeToVault<'_>) -> Result<(), ()> {
    match frame {
        EdgeToVault::OutStore(_) if !turn.said => turn.said = true,
        EdgeToVault::OutStatus(_) if turn.said => {}
        _ => return Err(()),
    }
    Ok(())
}

/// Why a connection of `edge-out` was closed: a closed list, for the operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    NewLink,
    LinkEnded,
    TookNothing,
    Fault,
    Closed,
}

impl Why {
    const fn word(self) -> &'static str {
        match self {
            Self::NewLink => "a new link",
            Self::LinkEnded => "the link ended",
            Self::TookNothing => "it took nothing",
            Self::Fault => "a fault of its frames",
            Self::Closed => "it closed",
        }
    }
}

/// The place for one frame, in one direction.
#[derive(Default)]
enum Place {
    #[default]
    Empty,
    /// Since when the pipe holds it.
    Held(Vec<u8>, Instant),
    /// It is being written, by the one with this number. The place is still taken.
    Taken(u64),
}

#[derive(Default)]
struct State {
    /// A link is up.
    link: bool,
    /// The number of the connection that is served.
    caller: Option<u64>,
    /// The last number given to a connection or to a frame that was taken.
    numbers: u64,
    turn: Turn,
    to_caller: Place,
    to_vault: Place,
}

impl State {
    /// What is under way for the connection is dropped (section 2).
    fn drop_caller(&mut self) {
        self.caller = None;
        self.turn = Turn::default();
        self.to_caller = Place::Empty;
        self.to_vault = Place::Empty;
    }

    fn number(&mut self) -> u64 {
        self.numbers += 1;
        self.numbers
    }

    /// Takes the frame of the place that `of` picks. The place stays taken until [`State::written`].
    fn take(&mut self, of: fn(&mut Self) -> &mut Place) -> Option<(Vec<u8>, Instant, u64)> {
        if !matches!(of(self), Place::Held(..)) {
            return None;
        }
        let number = self.number();
        match std::mem::replace(of(self), Place::Taken(number)) {
            Place::Held(bytes, since) => Some((bytes, since, number)),
            _ => None,
        }
    }

    /// Frees the place, unless it was emptied meanwhile.
    fn written(&mut self, of: fn(&mut Self) -> &mut Place, number: u64) {
        if matches!(of(self), Place::Taken(taken) if *taken == number) {
            *of(self) = Place::Empty;
        }
    }
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    news: Notify,
}

/// The state between the link and the socket. A clone is the same pipe.
#[derive(Clone, Default)]
pub struct Pipe(Arc<Shared>);

/// One `OutStore` or `OutStatus` for the vault, header included: at most 48 bytes. Its place in the pipe is taken
/// until this is dropped, so that drop comes after the flush.
pub struct OutFrame {
    bytes: Vec<u8>,
    pipe: Pipe,
    number: u64,
}

impl OutFrame {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for OutFrame {
    fn drop(&mut self) {
        self.pipe
            .state()
            .written(|state| &mut state.to_vault, self.number);
        self.pipe.0.news.notify_waiters();
    }
}

impl Pipe {
    /// Nothing panics while it is locked.
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until `met` gives something. It is asked after each change.
    async fn until<T>(&self, mut met: impl FnMut(&mut State) -> Option<T>) -> T {
        loop {
            // Made before the look, so that no change between the two is missed.
            let news = self.0.news.notified();
            let found = met(&mut self.state());
            if let Some(found) = found {
                return found;
            }
            news.await;
        }
    }

    /// A link is up from now on, or down. Each call closes the connection of `edge-out` (row 1).
    pub fn link(&self, up: bool) {
        let mut state = self.state();
        state.link = up;
        state.drop_caller();
        drop(state);
        self.0.news.notify_waiters();
    }

    /// A whole frame of outgoing mail from the vault. `Err` is a fault of the vault. The caller waits for
    /// [`Pipe::room`] before the next.
    pub fn frame(&self, frame: &VaultToEdge<'_>) -> Result<(), FrameError> {
        let mut state = self.state();
        match from_vault(&mut state.turn, frame)? {
            Does::Pass => {
                let mut bytes = Vec::new();
                frame.write(&mut bytes)?;
                state.to_caller = Place::Held(bytes, Instant::now());
            }
            // If the place is taken it is not said: the vault asks again (row 14).
            Does::Later(submission_id, account) if matches!(state.to_vault, Place::Empty) => {
                let mut bytes = Vec::new();
                EdgeToVault::OutStatus(OutStatus {
                    submission_id,
                    account: Uuid(account),
                    code: OutCode::Later(NO_CALLER),
                })
                .write(&mut bytes)?;
                state.to_vault = Place::Held(bytes, Instant::now());
            }
            Does::Later(..) | Does::Drop => {}
        }
        drop(state);
        self.0.news.notify_waiters();
        Ok(())
    }

    /// Ends when no frame is held for `edge-out`, and at once if none is.
    pub async fn room(&self) {
        self.until(|state| matches!(state.to_caller, Place::Empty).then_some(()))
            .await;
    }

    /// The next frame for the vault. Dropping the wait loses nothing.
    pub async fn next(&self) -> OutFrame {
        let (bytes, _, number) = self
            .until(|state| state.take(|state| &mut state.to_vault))
            .await;
        OutFrame {
            bytes,
            pipe: self.clone(),
            number,
        }
    }

    fn up(&self) -> bool {
        self.state().link
    }

    /// The place of the one connection. None without a link, or while one is served (rows 2 and 4).
    pub fn claim(&self) -> Option<Claim> {
        let mut state = self.state();
        if !state.link || state.caller.is_some() {
            return None;
        }
        let number = state.number();
        state.caller = Some(number);
        state.turn = Turn::default();
        state.to_caller = Place::Empty;
        Some(Claim {
            pipe: self.clone(),
            number,
        })
    }
}

/// The connection that the pipe serves. Dropping it drops what is under way.
pub struct Claim {
    pipe: Pipe,
    number: u64,
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut state = self.pipe.state();
        if state.caller == Some(self.number) {
            state.drop_caller();
        }
        drop(state);
        self.pipe.0.news.notify_waiters();
    }
}

impl Claim {
    /// Serves the connection until it ends, closes it and says why. `frame` is the time that one frame has, in
    /// either direction.
    pub async fn converse(
        self,
        stream: impl AsyncRead + AsyncWrite + Send,
        frame: Duration,
    ) -> Why {
        let (input, output) = io::split(stream);
        select! {
            // First, so that the end of the link is the reason even if the socket fails with it.
            biased;
            why = self.gone() => why,
            why = self.hear(input, frame) => why,
            why = self.tell(output, frame) => why,
        }
    }

    /// Ends when a link has come or gone.
    async fn gone(&self) -> Why {
        let up = self
            .pipe
            .until(|state| (state.caller != Some(self.number)).then_some(state.link))
            .await;
        if up { Why::NewLink } else { Why::LinkEnded }
    }

    /// Reads the frames of `edge-out`, each only once the link has written the one before (row 6).
    async fn hear(&self, mut input: impl AsyncRead + Unpin, frame: Duration) -> Why {
        loop {
            let mut bytes = [0; LARGEST];
            // Between two frames it may be silent for ever.
            if input.read_exact(&mut bytes[..1]).await.is_err() {
                return Why::Closed;
            }
            let until = Instant::now() + frame;
            let length = match timeout_at(until, rest(&mut input, &mut bytes)).await {
                Ok(Ok(length)) => length,
                Ok(Err(why)) => return why,
                Err(_) => return Why::Fault,
            };
            let bytes = bytes.get(..length).unwrap_or_default();
            if let Err(why) = self.say(bytes).await {
                return why;
            }
        }
    }

    /// Hands a whole frame to the link, and waits until it is written.
    async fn say(&self, bytes: &[u8]) -> Result<(), Why> {
        let mut budget = Budget::new(LARGEST);
        let Ok(Some((frame, _))) = EdgeToVault::read(bytes, &mut budget) else {
            return Err(Why::Fault);
        };
        {
            let mut state = self.pipe.state();
            if state.caller == Some(self.number) {
                from_caller(&mut state.turn, &frame).map_err(|()| Why::Fault)?;
            }
        }
        // Never true once the connection is not ours: `gone` ends it then.
        self.pipe
            .until(|state| {
                let free =
                    state.caller == Some(self.number) && matches!(state.to_vault, Place::Empty);
                free.then(|| state.to_vault = Place::Held(bytes.to_vec(), Instant::now()))
            })
            .await;
        self.pipe.0.news.notify_waiters();
        self.pipe
            .until(|state| matches!(state.to_vault, Place::Empty).then_some(()))
            .await;
        Ok(())
    }

    /// Writes the frames for `edge-out`.
    async fn tell(&self, mut output: impl AsyncWrite + Unpin, frame: Duration) -> Why {
        loop {
            let (bytes, since, number) = self
                .pipe
                .until(|state| {
                    let ours = state.caller == Some(self.number);
                    ours.then(|| state.take(|state| &mut state.to_caller))
                        .flatten()
                })
                .await;
            let write = async {
                output.write_all(&bytes).await?;
                output.flush().await
            };
            // One time from the hand-over to the last byte (OP-10). A deadline for each byte would have no end.
            match timeout_at(since + frame, write).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Why::Closed,
                Err(_) => return Why::TookNothing,
            }
            self.pipe
                .state()
                .written(|state| &mut state.to_caller, number);
            self.pipe.0.news.notify_waiters();
        }
    }
}

/// The frame whose first byte is in `bytes`, and nothing of the next. Gives its length.
async fn rest(
    input: &mut (impl AsyncRead + Unpin),
    bytes: &mut [u8; LARGEST],
) -> Result<usize, Why> {
    input
        .read_exact(&mut bytes[1..HEADER])
        .await
        .map_err(|_| Why::Closed)?;
    // The header alone refuses an unknown type, and a `len` that the budget of one frame does not cover.
    let header = EdgeToVault::read(&bytes[..HEADER], &mut Budget::new(LARGEST));
    if header.map_err(|_| Why::Fault)?.is_some() {
        return Ok(HEADER);
    }
    let len = bytes
        .first_chunk()
        .map_or(0, |len| u32::from_be_bytes(*len));
    let whole = usize::try_from(len).map_or(LARGEST + 1, |len| len.saturating_add(4));
    let body = bytes.get_mut(HEADER..whole).ok_or(Why::Fault)?;
    input.read_exact(body).await.map_err(|_| Why::Closed)?;
    Ok(whole)
}

/// Takes the connections of `edge-out`, one at a time, until the spool stops. `uid` is the only user that is
/// served, asked before a byte is read or written.
pub async fn serve(listener: UnixListener, pipe: Pipe, uid: u32, frame: Duration) -> Infallible {
    let mut callers = JoinSet::new();
    let mut refused = LogLimit::default();
    let mut opened = LogLimit::default();
    let mut closed = LogLimit::default();
    loop {
        let accepted = select! {
            // Reap closed callers before accepting another.
            biased;
            result = callers.join_next(), if !callers.is_empty() => {
                if let Some(Ok(why)) = result {
                    closed.log(|left_out| info!("the connection of edge-out is closed", reason = Why::word(why), left_out = left_out));
                }
                continue;
            }
            accepted = listener.accept() => accepted,
        };
        match accepted {
            Ok((stream, _)) => {
                if !pipe.up() {
                    continue;
                }
                let peer = stream.peer_cred().ok().map(|peer| peer.uid());
                if peer != Some(uid) {
                    refused.log(|left_out| match peer {
                        Some(uid) => warn!(
                            "refused",
                            uid = uid,
                            reason = "unknown caller",
                            left_out = left_out
                        ),
                        None => warn!(
                            "refused",
                            uid = "none",
                            reason = "unknown caller",
                            left_out = left_out
                        ),
                    });
                    continue;
                }
                if let Some(claim) = pipe.claim() {
                    opened.log(|left_out| info!("edge-out is connected", left_out = left_out));
                    callers.spawn(claim.converse(stream, frame));
                }
            }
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

/// At most one line a second for each kind of connection event. The next line counts the ones left out.
#[derive(Default)]
struct LogLimit {
    last: Option<Instant>,
    left_out: u64,
}

impl LogLimit {
    fn log(&mut self, write: impl FnOnce(u64)) {
        if self
            .last
            .is_some_and(|last| last.elapsed() < Duration::from_secs(1))
        {
            self.left_out = self.left_out.saturating_add(1);
            return;
        }
        self.last = Some(Instant::now());
        write(std::mem::take(&mut self.left_out));
    }
}

#[cfg(test)]
mod tests;
