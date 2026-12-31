//! Encrypts a message while it arrives, keeps only the ciphertext in `edge-spool`, and reads it back (SCR-107, R1 to
//! R6; SCR-051, Part 3 for the socket). **For disposable test keys only. Not reviewed by a cryptographer.**
//!
//! One [`Staging`] is one message over one connection. Dropping it, or the [`Staged`] it becomes, closes the
//! connection, which deletes the file, and wipes the key.

use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::io::Read;
use std::net::IpAddr;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream as StdStream;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

use inkfold_evp::{
    Budget, LARGEST_PIECE, MOST_READ_BACKS, SpoolToStaging, StagingRefusal, StagingToSpool,
};
use inkfold_obs::info;
use inkfold_pgp::{Error, StagedMessage, StagingWriter};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::select;
use tokio::time::{Instant, timeout};
use zeroize::Zeroizing;

use crate::admission::network;
use crate::handover::{Deadlines, Spool};

/// R4: the least that `S` is, four of the largest staged files.
const LEAST_SPOOL_BYTES: u64 = 209_766_464;
/// R2, rule 7: from the first byte of a frame to its last. Every other wait is the caller's.
const FRAME: Duration = Duration::from_secs(30);
/// R9: the least time between two lines of the counts.
const LINE_EVERY: Duration = Duration::from_mins(1);
/// One chunk of the staged bytes with its tag (R1).
const SEALED: u64 = 65_552;
/// The most text that one call of the reader gives, if no piece crosses a multiple of [`SEALED`]: two chunks.
const TEXT: usize = 131_072;
/// The most ciphertext that waits: under one frame, and one sealed chunk behind it (R5, step 2).
const WAITING: usize = 131_087;
/// `Refused`, the only frame that may come before `ReadBack`.
const REFUSAL: usize = 6;
const STAGE: u8 = 0x25;

/// Why there is no staged message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotStaged {
    /// No byte of a message came (R1).
    Empty,
    /// The network's part, or `S`, or a full disk: `452 4.3.1` (R4).
    NoRoom,
    /// Anything else of ours: `451 4.3.0` (R5).
    Failed,
}

/// One for the process: what each sender network holds (R4), and the counts of R9.
pub struct Budgets {
    /// `S / 4`.
    share: u64,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    held: HashMap<IpAddr, u64>,
    /// Refusals for the part of a network, and by `Refused` 1, since the start.
    network: u64,
    spool: u64,
    written: Option<Instant>,
}

#[derive(Clone, Copy)]
enum Full {
    Network,
    Spool,
}

impl Budgets {
    /// `spool_bytes` is `edge.spool_bytes`.
    pub fn new(spool_bytes: u64) -> Self {
        Self {
            share: (spool_bytes / 8).max(LEAST_SPOOL_BYTES) / 4,
            state: Mutex::default(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // No change of the counts can stop half way.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn refused(&self, by: Full) {
        let mut state = self.state();
        match by {
            Full::Network => state.network += 1,
            Full::Spool => state.spool += 1,
        }
        if state
            .written
            .is_none_or(|then| then.elapsed() >= LINE_EVERY)
        {
            state.written = Some(Instant::now());
            info!(
                "staging refused for a full budget",
                network = state.network,
                spool = state.spool
            );
        }
    }
}

/// What one message holds of its network's part. Dropping it gives all of it back.
struct Charge<'a> {
    budgets: &'a Budgets,
    network: IpAddr,
    bytes: u64,
}

impl Charge<'_> {
    fn add(&mut self, bytes: usize) -> Result<(), NotStaged> {
        let bytes = bytes as u64;
        let mut state = self.budgets.state();
        let held = state.held.get(&self.network).copied().unwrap_or_default();
        if bytes > self.budgets.share.saturating_sub(held) {
            drop(state);
            self.budgets.refused(Full::Network);
            return Err(NotStaged::NoRoom);
        }
        state.held.insert(self.network, held + bytes);
        self.bytes += bytes;
        Ok(())
    }
}

impl Drop for Charge<'_> {
    fn drop(&mut self) {
        let mut state = self.budgets.state();
        if let Some(held) = state.held.get_mut(&self.network) {
            *held = held.saturating_sub(self.bytes);
            if *held == 0 {
                state.held.remove(&self.network);
            }
        }
    }
}

/// The staging connection of one message, once it is open.
struct Connection<'a> {
    // Before `charge`: it closes before its bytes are given back.
    stream: Option<UnixStream>,
    path: PathBuf,
    uid: u32,
    deadlines: Deadlines,
    /// What has come of an answer before `ReadBack`.
    answer: [u8; REFUSAL],
    have: usize,
    charge: Charge<'a>,
}

impl Connection<'_> {
    /// Charges and sends one `Stage`, over a connection that it opens first if there is none.
    async fn stage(&mut self, bytes: &[u8]) -> Result<(), NotStaged> {
        self.charge.add(bytes.len())?;
        if self.stream.is_none() {
            self.stream = Some(self.connect().await?);
        }
        let Some(stream) = self.stream.as_mut() else {
            return Err(NotStaged::Failed);
        };
        let (mut read, mut write) = stream.split();
        let (header, length) = stage_header(bytes.len());
        let header = header.get(..length).unwrap_or_default();
        // `None` if the spool said something, or closed, while we were sending.
        let sent = select! {
            biased;
            _ = arrive(&mut read, &mut self.answer, &mut self.have) => None,
            sent = write_frame(&mut write, header, bytes, self.deadlines.room) => Some(sent),
        };
        match sent {
            Some(Ok(())) => return Ok(()),
            Some(Err(Unsent::Late)) => return Err(NotStaged::Failed),
            // An answer can still wait in it.
            Some(Err(Unsent::Closed)) => {
                let _whole_or_not = timeout(
                    self.deadlines.answer,
                    arrive(&mut read, &mut self.answer, &mut self.have),
                )
                .await;
            }
            None => {}
        }
        let said = decode(self.answer.get(..self.have).unwrap_or_default());
        Err(self.why(said))
    }

    async fn connect(&self) -> Result<UnixStream, NotStaged> {
        let Ok(Ok(stream)) = timeout(self.deadlines.room, UnixStream::connect(&self.path)).await
        else {
            return Err(NotStaged::Failed);
        };
        // SCR-059, S6: nothing goes to anybody else.
        if !stream.peer_cred().is_ok_and(|peer| peer.uid() == self.uid) {
            return Err(NotStaged::Failed);
        }
        Ok(stream)
    }

    /// What an answer means that is not the one that was waited for.
    fn why(&self, said: Option<SpoolToStaging<'_>>) -> NotStaged {
        match said {
            Some(SpoolToStaging::Refused(StagingRefusal::NoRoom)) => {
                self.charge.budgets.refused(Full::Spool);
                NotStaged::NoRoom
            }
            _ => NotStaged::Failed,
        }
    }

    /// Sends `ReadBack`. If that fails, the answer says why, or does not come.
    async fn ask(&mut self) -> Result<(), NotStaged> {
        let mut frame = Vec::with_capacity(5);
        StagingToSpool::ReadBack
            .write(&mut frame)
            .map_err(|_| NotStaged::Failed)?;
        if let Some(stream) = self.stream.as_mut() {
            // What is here now came before `ReadBack`: `staged` takes none of it for a `Staged`. The system is asked,
            // because tokio hears of bytes only when the runtime has looked (as in `handover.rs`).
            let twin = stream.as_fd().try_clone_to_owned();
            let mut twin = StdStream::from(twin.map_err(|_| NotStaged::Failed)?);
            let into = self.answer.get_mut(self.have..).unwrap_or_default();
            // Nothing there, or an error that the next read meets again.
            self.have += twin.read(into).unwrap_or(0);
            let _the_answer_tells = write_frame(stream, &frame, &[], self.deadlines.room).await;
        }
        Ok(())
    }

    /// The bytes of the next `Staged`, read into `frame`.
    async fn staged<'f>(&mut self, frame: &'f mut [u8]) -> Result<&'f [u8], NotStaged> {
        // What came of a `Refused` while we were sending begins this answer.
        let mut have = std::mem::take(&mut self.have);
        let early = have > 0;
        if let Some(start) = frame.get_mut(..have) {
            start.copy_from_slice(self.answer.get(..have).unwrap_or_default());
        }
        let Some(stream) = self.stream.as_mut() else {
            return Err(NotStaged::Failed);
        };
        if have == 0 {
            let first = frame.get_mut(..1).unwrap_or_default();
            let Ok(Ok(read @ 1..)) = timeout(self.deadlines.answer, stream.read(first)).await
            else {
                return Err(NotStaged::Failed);
            };
            have = read;
        }
        if timeout(FRAME, arrive(stream, frame, &mut have)).await != Ok(true) {
            return Err(NotStaged::Failed);
        }
        match decode(frame.get(..have).unwrap_or_default()) {
            Some(SpoolToStaging::Staged(staged)) if !early => Ok(staged.bytes),
            said => Err(self.why(said)),
        }
    }
}

/// The `len`, the type and the length of the bytes of a `Stage` of `bytes` bytes, and how much of the array that is.
/// Written here and not by the codec, which copies the bytes into a second buffer (R6).
fn stage_header(bytes: usize) -> ([u8; 8], usize) {
    let mut header = [0; 8];
    let mut at = 5;
    let mut left = bytes;
    for byte in header.iter_mut().skip(5) {
        let [low, ..] = left.to_le_bytes();
        left >>= 7;
        at += 1;
        if left == 0 {
            *byte = low & 0x7f;
            break;
        }
        *byte = low | 0x80;
    }
    // At most 65,540, so it fits.
    let len = u32::try_from(at - 4 + bytes).unwrap_or(u32::MAX);
    let [a, b, c, d] = len.to_be_bytes();
    let [e0, e1, e2, e3, kind, ..] = &mut header;
    (*e0, *e1, *e2, *e3, *kind) = (a, b, c, d, STAGE);
    (header, at)
}

enum Unsent {
    /// The connection takes nothing more.
    Closed,
    Late,
}

/// `room` is the wait until the first byte is taken; the rest of the frame has [`FRAME`].
async fn write_frame(
    out: &mut (impl AsyncWrite + Unpin),
    header: &[u8],
    body: &[u8],
    room: Duration,
) -> Result<(), Unsent> {
    let taken = match timeout(room, out.write(header)).await {
        Err(_) => return Err(Unsent::Late),
        Ok(Err(_) | Ok(0)) => return Err(Unsent::Closed),
        Ok(Ok(taken)) => taken,
    };
    let rest = async {
        out.write_all(header.get(taken..).unwrap_or_default())
            .await?;
        out.write_all(body).await
    };
    match timeout(FRAME, rest).await {
        Err(_) => Err(Unsent::Late),
        Ok(written) => written.map_err(|_| Unsent::Closed),
    }
}

/// Reads until `buffer` holds one whole frame of `edge-spool`, of which `have` bytes came already. `false` for a
/// close, a broken frame and one that does not fit. Nothing is lost if this is dropped, and nothing behind the frame
/// is read.
async fn arrive(
    stream: &mut (impl AsyncRead + Unpin),
    buffer: &mut [u8],
    have: &mut usize,
) -> bool {
    loop {
        let came = buffer.get(..*have).unwrap_or_default();
        match SpoolToStaging::read(came, &mut Budget::new(SpoolToStaging::LARGEST_FRAME)) {
            Ok(Some(_)) => return true,
            Ok(None) => {}
            Err(_) => return false,
        }
        let end = match came.first_chunk() {
            Some(len) => 4usize.saturating_add(u32::from_be_bytes(*len) as usize),
            None => 4,
        };
        let end = end.min(buffer.len());
        let Some(into) = buffer.get_mut(*have..end) else {
            return false;
        };
        match stream.read(into).await {
            Ok(0) | Err(_) => return false,
            Ok(read) => *have += read,
        }
    }
}

/// The frame at the start of `bytes`, if it is whole and in order.
fn decode(bytes: &[u8]) -> Option<SpoolToStaging<'_>> {
    let mut budget = Budget::new(SpoolToStaging::LARGEST_FRAME);
    let read = SpoolToStaging::read(bytes, &mut budget);
    read.ok().flatten().map(|(frame, _)| frame)
}

/// One message on its way to the spool.
pub struct Staging<'a> {
    /// After an error there is nothing left: no connection, no key, no bytes.
    live: Result<Live<'a>, NotStaged>,
}

struct Live<'a> {
    writer: StagingWriter,
    connection: Connection<'a>,
    /// Ciphertext that waits for a whole frame. Never grows.
    waiting: Vec<u8>,
}

impl<'a> Staging<'a> {
    /// Draws the key and the salt. Nothing is opened yet.
    ///
    /// # Errors
    /// [`NotStaged::Failed`] if the random source gives nothing.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the card's signature; `handover::Spool` is not `Copy`"
    )]
    pub fn new(
        spool: Spool<'_>,
        budgets: &'a Budgets,
        peer: IpAddr,
        deadlines: Deadlines,
    ) -> Result<Self, NotStaged> {
        let writer = StagingWriter::new().map_err(|_| NotStaged::Failed)?;
        let charge = Charge {
            budgets,
            network: network(peer),
            bytes: 0,
        };
        let connection = Connection {
            stream: None,
            path: spool.path.to_path_buf(),
            uid: spool.uid,
            deadlines,
            answer: [0; REFUSAL],
            have: 0,
            charge,
        };
        Ok(Self {
            live: Ok(Live {
                writer,
                connection,
                waiting: Vec::with_capacity(WAITING),
            }),
        })
    }

    /// Encrypts the next bytes of the message, and sends each frame that is full now.
    ///
    /// # Errors
    /// Once staging has ended: every later call says the same and drops its bytes.
    pub async fn piece(&mut self, bytes: &[u8]) -> Result<(), NotStaged> {
        // Taken out, so that a call that is dropped half way leaves nothing behind.
        let live = std::mem::replace(&mut self.live, Err(NotStaged::Failed));
        self.live = match live {
            Ok(live) => live.piece(bytes).await,
            Err(why) => Err(why),
        };
        self.live.as_ref().map(|_| ()).map_err(|why| *why)
    }

    /// The end of the data: the last chunk and the final tag, and all of it sent.
    ///
    /// # Errors
    /// [`NotStaged::Empty`] if no byte came; else as [`Self::piece`].
    pub async fn end(self) -> Result<Staged<'a>, NotStaged> {
        let Live {
            writer,
            mut connection,
            mut waiting,
        } = self.live?;
        let message = writer.finish(&mut waiting).map_err(|error| match error {
            Error::EmptyMessage => NotStaged::Empty,
            _ => NotStaged::Failed,
        })?;
        for frame in waiting.chunks(LARGEST_PIECE) {
            connection.stage(frame).await?;
        }
        Ok(Staged::new(message, connection))
    }
}

impl Live<'_> {
    async fn piece(mut self, bytes: &[u8]) -> Result<Self, NotStaged> {
        // No more than a chunk a call, so that the writer appends at most one.
        for part in bytes.chunks(LARGEST_PIECE) {
            let written = self.writer.write(part, &mut self.waiting);
            self.writer = written.map_err(|_| NotStaged::Failed)?;
            while let Some(frame) = self.waiting.get(..LARGEST_PIECE) {
                self.connection.stage(frame).await?;
                self.waiting.drain(..LARGEST_PIECE);
            }
        }
        Ok(self)
    }
}

/// The text of one call of the reader, on its way to the caller.
#[derive(Default)]
struct Shared {
    text: Zeroizing<Vec<u8>>,
    /// How much of it the caller has.
    at: usize,
    /// The final tag of a read was right, and the caller has not heard it.
    done: bool,
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A message that is staged whole. Dropping it closes the connection, which deletes it (R2).
pub struct Staged<'a> {
    length: u64,
    shared: Arc<Mutex<Shared>>,
    /// Owns the key and the connection, and reads for as long as it is asked. A future, because the reader of
    /// `inkfold-pgp` borrows the message, and both have to live from one call to the next.
    reading: Pin<Box<dyn Future<Output = NotStaged> + Send + 'a>>,
    failed: Option<NotStaged>,
}

impl<'a> Staged<'a> {
    fn new(message: StagedMessage, connection: Connection<'a>) -> Self {
        let shared = Arc::<Mutex<Shared>>::default();
        Self {
            length: message.length(),
            reading: Box::pin(reading(message, connection, Arc::clone(&shared))),
            shared,
            failed: None,
        }
    }

    /// The bytes of the message.
    pub fn length(&self) -> u64 {
        self.length
    }

    /// Puts into `out` text of chunks whose tag was right, and says how many bytes. `None` comes only after the
    /// final tag was checked: **nothing that was given is the message before it.** The call after `None` begins a
    /// new read from the first byte.
    ///
    /// # Errors
    /// [`NotStaged::Failed`], or [`NotStaged::NoRoom`] for `Refused` 1. Every later call says the same.
    pub async fn read_back(&mut self, out: &mut [u8]) -> Result<Option<usize>, NotStaged> {
        if let Some(why) = self.failed {
            return Err(why);
        }
        loop {
            {
                let mut shared = lock(&self.shared);
                let rest = shared.text.get(shared.at..).unwrap_or_default();
                if !rest.is_empty() {
                    let count = rest.len().min(out.len());
                    for (to, from) in out.iter_mut().zip(rest) {
                        *to = *from;
                    }
                    shared.at += count;
                    return Ok(Some(count));
                }
                if std::mem::take(&mut shared.done) {
                    return Ok(None);
                }
            }
            let failed = poll_fn(|context| match self.reading.as_mut().poll(context) {
                Poll::Ready(why) => Poll::Ready(Some(why)),
                Poll::Pending => {
                    let shared = lock(&self.shared);
                    if shared.done || shared.at < shared.text.len() {
                        Poll::Ready(None)
                    } else {
                        Poll::Pending
                    }
                }
            })
            .await;
            if let Some(why) = failed {
                // The future is over and is not polled again.
                self.failed = Some(why);
                return Err(why);
            }
        }
    }
}

/// Stops until it is polled again. Only [`Staged::read_back`] polls, so no waker is kept.
async fn hand_on() {
    let mut polled = false;
    poll_fn(|_| {
        if std::mem::replace(&mut polled, true) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

/// One read after the other, as long as each ends well. It gives only the reason for which one did not.
async fn reading(
    message: StagedMessage,
    mut connection: Connection<'_>,
    shared: Arc<Mutex<Shared>>,
) -> NotStaged {
    // Empty so far, so this leaves no copy behind.
    lock(&shared).text.reserve_exact(TEXT);
    let mut frame = vec![0; SpoolToStaging::LARGEST_FRAME];
    // R2, rule 3: the session keeps the number.
    for _ in 0..MOST_READ_BACKS {
        if let Err(why) = read_once(&message, &mut connection, &shared, &mut frame).await {
            return why;
        }
        lock(&shared).done = true;
        hand_on().await;
    }
    NotStaged::Failed
}

async fn read_once(
    message: &StagedMessage,
    connection: &mut Connection<'_>,
    shared: &Mutex<Shared>,
    frame: &mut [u8],
) -> Result<(), NotStaged> {
    let total = message.staged_length();
    connection.ask().await?;
    // The reader counts bytes only: there are no packets here.
    let mut budget = inkfold_pgp::Budget {
        bytes: total,
        packets: 0,
        depth: 0,
    };
    let mut reader = message.reader();
    let mut came = 0;
    while came < total {
        let bytes = connection.staged(frame).await?;
        // R2, rule 3: frames of 65,536 and the rest.
        if bytes.len() as u64 != (total - came).min(LARGEST_PIECE as u64) {
            return Err(NotStaged::Failed);
        }
        // No piece crosses the end of a chunk, so the reader gives at most two chunks a call (R6).
        let border = usize::try_from(SEALED - came % SEALED).unwrap_or(usize::MAX);
        let (first, rest) = bytes.split_at(bytes.len().min(border));
        for piece in [first, rest] {
            if piece.is_empty() {
                continue;
            }
            let read = reader.read(piece, &mut lock(shared).text, &mut budget);
            reader = read.map_err(|_| NotStaged::Failed)?;
            came += piece.len() as u64;
            if !lock(shared).text.is_empty() {
                hand_on().await;
                let mut shared = lock(shared);
                shared.text.clear();
                shared.at = 0;
            }
        }
    }
    reader.finish().map_err(|_| NotStaged::Failed)
}

#[cfg(test)]
pub(crate) mod tests;
