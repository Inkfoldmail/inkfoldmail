//! Hands one message, as sealed records, over one connection to `edge-spool` (SCR-051, Part 3; SCR-059, S6), and says
//! what is known at the end. It never tries again. Dropping the future closes the connection.

use std::io::{ErrorKind, Read};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream as StdStream;
use std::path::Path;
use std::time::Duration;

use inkfold_evp::{
    Budget, EdgeSig, LARGEST_PIECE, MOST_RECORDS, Order, Piece, Record, SessionToSpool,
    SpoolRefusal, SpoolToSession, Verdict,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::net::unix::ReadHalf;
use tokio::select;
use tokio::time::{Instant, timeout, timeout_at};

/// What is known of the message at the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandedOver {
    /// `Stored` was read, after `Commit` was sent. Nothing else allows a `250`.
    Stored,
    /// Nothing is stored, and there is no room: code 1, or a message above the largest size.
    NoRoom,
    /// Nothing is stored: the spool was absent or refused, a record was not in order, or the connection ended before
    /// `Commit` was sent.
    NotStored,
    /// `Commit` was sent and no `Stored` came, or code 3. Stored whole or not at all, and nobody knows which. It allows
    /// no `250`, no permanent reply and no second hand-over. **A [`hand_over`] that was dropped counts as this too.**
    MayBeStored,
}

/// Where the spool listens, and the UID that it has.
pub struct Spool<'a> {
    pub path: &'a Path,
    pub uid: u32,
}

/// The two deadlines of the session (SCR-051, section 11). There is no default.
#[derive(Clone, Copy)]
pub struct Deadlines {
    /// For the answer, from the last byte of `Commit` or from a write that failed.
    pub answer: Duration,
    /// For the connection to take one whole frame.
    pub room: Duration,
    /// No `Commit` goes out after it, and nothing more is sent (SCR-107, R7). The wait for the answer to a `Commit`
    /// that went out in time is not cut. `None`: there is no such time.
    pub commit_by: Option<Instant>,
}

/// A part of a sealed record. They are sent in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Pkesk,
    Envelope,
    Seipd,
    Previews,
}

/// One sealed record. Waiting for it has no deadline here.
pub trait Sealed: Send {
    /// The lengths in it are promises: a part that is shorter or longer ends the hand-over.
    fn record(&self) -> Record<'_>;

    /// Read to its end, one part after the other.
    fn part(&mut self, part: Part) -> &mut (dyn AsyncRead + Send + Unpin);

    /// Asked for after the last byte of the last part. `None` if there is none.
    fn edge_sig(self) -> impl Future<Output = Option<EdgeSig>> + Send;
}

/// Hands over one message: a record for each of `accounts` accounts.
///
/// Dropping the future closes the connection. **The caller then has to count the message as
/// [`HandedOver::MayBeStored`]:** `Commit` may have gone out, and nobody is left to say so.
pub async fn hand_over<R: Sealed>(
    spool: Spool<'_>,
    accounts: usize,
    records: impl IntoIterator<Item = R, IntoIter: Send> + Send,
    deadlines: Deadlines,
) -> HandedOver {
    if !(1..=MOST_RECORDS).contains(&accounts) {
        return HandedOver::NotStored;
    }
    let Ok(Ok(mut stream)) = timeout(deadlines.room, UnixStream::connect(spool.path)).await else {
        return HandedOver::NotStored;
    };
    // A false `Stored` loses mail, so nobody else may give one.
    if !stream.peer_cred().is_ok_and(|peer| peer.uid() == spool.uid) {
        return HandedOver::NotStored;
    }
    let (read, write) = stream.split();
    let mut answer = Answer::new(read);
    let mut out = Out {
        stream: write,
        room: deadlines.room,
        order: Order::new(),
        frame: Vec::new(),
    };

    let sent = select! {
        biased;
        said = answer.next() => return result(said, Commit::NotSent),
        sent = by(deadlines.commit_by, send(&mut out, accounts, records)) => sent,
    };
    match sent {
        // The look comes last, right before `Commit`: an answer that is there already is not about it.
        Ok(()) if !answer.has_begun() => {}
        Ok(()) | Err(Failed::Closed) => {
            let said = timeout(deadlines.answer, answer.next()).await;
            return result(said.unwrap_or(None), Commit::NotSent);
        }
        Err(Failed::Late) => return HandedOver::NotStored,
        Err(Failed::Ours(result)) => return result,
    }

    // The write below gets one try even with its time over, so the time is looked at here.
    if deadlines.commit_by.is_some_and(|by| Instant::now() >= by) {
        return HandedOver::NotStored;
    }
    let mut commit = Commit::NotSent;
    let said = select! {
        biased;
        said = answer.next() => said,
        sent = by(deadlines.commit_by, out.commit(&mut commit)) => match sent {
            Ok(()) | Err(Failed::Closed) => {
                timeout(deadlines.answer, answer.next()).await.unwrap_or(None)
            }
            Err(_) => None,
        },
    };
    result(said, commit)
}

/// `work`, ended at `time`.
async fn by(
    time: Option<Instant>,
    work: impl Future<Output = Result<(), Failed>>,
) -> Result<(), Failed> {
    match time {
        Some(time) => timeout_at(time, work).await.unwrap_or(Err(Failed::Late)),
        None => work.await,
    }
}

/// How much of `Commit` the connection has taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Commit {
    NotSent,
    Begun,
    Sent,
}

/// The only place that says [`HandedOver::Stored`]. `said` is `None` for a close, a broken frame and a deadline.
fn result(said: Option<SpoolToSession>, commit: Commit) -> HandedOver {
    match said {
        Some(SpoolToSession::Stored) if commit == Commit::Sent => HandedOver::Stored,
        Some(SpoolToSession::Refused(code)) => match code {
            SpoolRefusal::NoRoom => HandedOver::NoRoom,
            SpoolRefusal::NameInUse | SpoolRefusal::BadRecord => HandedOver::NotStored,
            // Also before `Commit`: the next start of the spool settles the message (SCR-051, section 11).
            SpoolRefusal::Failed => HandedOver::MayBeStored,
        },
        _ if commit == Commit::NotSent => HandedOver::NotStored,
        _ => HandedOver::MayBeStored,
    }
}

/// Why no more is sent.
enum Failed {
    /// The connection takes nothing more. An answer can still wait in it.
    Closed,
    /// No room in time.
    Late,
    /// The message is not in order. `Commit` was not sent.
    Ours(HandedOver),
}

const NOT_IN_ORDER: Failed = Failed::Ours(HandedOver::NotStored);

/// Sends everything but `Commit`.
async fn send<R: Sealed>(
    out: &mut Out<impl AsyncWrite + Send + Unpin>,
    accounts: usize,
    records: impl IntoIterator<Item = R, IntoIter: Send> + Send,
) -> Result<(), Failed> {
    let mut sent = 0;
    let mut piece = vec![0; LARGEST_PIECE];
    for mut sealed in records {
        if sent == accounts {
            return Err(NOT_IN_ORDER);
        }
        let record = sealed.record();
        let parts = [
            (Part::Pkesk, record.pkesk_len),
            (Part::Envelope, record.envelope_len),
            (Part::Seipd, record.seipd_len),
            (Part::Previews, record.previews_len),
        ];
        out.frame(&SessionToSpool::Record(record)).await?;
        let mut have = 0;
        for (part, len) in parts {
            let mut had = 0;
            // Up to the end of the part, and not to its length.
            loop {
                let read = sealed.part(part).read(&mut piece[have..]).await;
                let read = read.map_err(|_| NOT_IN_ORDER)?;
                if read == 0 {
                    break;
                }
                had += read;
                have += read;
                if have == piece.len() {
                    out.frame(&SessionToSpool::Piece(Piece { bytes: &piece }))
                        .await?;
                    have = 0;
                }
            }
            // `Order` sees the sum of the four, and the spool too. Only this sees two that are exchanged.
            if had != len as usize {
                return Err(NOT_IN_ORDER);
            }
        }
        if have > 0 {
            let bytes = &piece[..have];
            out.frame(&SessionToSpool::Piece(Piece { bytes })).await?;
        }
        let edge_sig = sealed.edge_sig().await.ok_or(NOT_IN_ORDER)?;
        out.frame(&SessionToSpool::EdgeSig(edge_sig)).await?;
        sent += 1;
    }
    // The spool cannot notice a record that was forgotten.
    if sent == accounts {
        Ok(())
    } else {
        Err(NOT_IN_ORDER)
    }
}

struct Out<W> {
    stream: W,
    room: Duration,
    order: Order,
    frame: Vec<u8>,
}

impl<W: AsyncWrite + Send + Unpin> Out<W> {
    /// Puts the frame into `self.frame` if it may come now.
    fn prepare(&mut self, frame: &SessionToSpool<'_>) -> Result<(), Failed> {
        match self.order.next(frame) {
            Verdict::GoOn => {}
            Verdict::Refuse(SpoolRefusal::NoRoom) => return Err(Failed::Ours(HandedOver::NoRoom)),
            Verdict::Refuse(_) | Verdict::Close => return Err(NOT_IN_ORDER),
        }
        self.frame.clear();
        frame.write(&mut self.frame).map_err(|_| NOT_IN_ORDER)
    }

    async fn frame(&mut self, frame: &SessionToSpool<'_>) -> Result<(), Failed> {
        self.prepare(frame)?;
        match timeout(self.room, self.stream.write_all(&self.frame)).await {
            Ok(written) => written.map_err(|_| Failed::Closed),
            Err(_) => Err(Failed::Late),
        }
    }

    /// `commit` is right at every moment, also if this is dropped.
    async fn commit(&mut self, commit: &mut Commit) -> Result<(), Failed> {
        self.prepare(&SessionToSpool::Commit)?;
        let mut rest = &self.frame[..];
        let written = timeout(self.room, async {
            while !rest.is_empty() {
                match self.stream.write(rest).await {
                    Ok(0) | Err(_) => return Err(Failed::Closed),
                    Ok(taken) => rest = &rest[taken..],
                }
                *commit = if rest.is_empty() {
                    Commit::Sent
                } else {
                    Commit::Begun
                };
            }
            Ok(())
        });
        written.await.unwrap_or(Err(Failed::Late))
    }
}

/// The one answer, as far as it has come.
struct Answer<'a> {
    stream: ReadHalf<'a>,
    bytes: [u8; SpoolToSession::LARGEST_FRAME],
    have: usize,
    budget: Budget,
}

impl<'a> Answer<'a> {
    fn new(stream: ReadHalf<'a>) -> Self {
        Self {
            stream,
            bytes: [0; SpoolToSession::LARGEST_FRAME],
            have: 0,
            budget: Budget::new(SpoolToSession::LARGEST_FRAME),
        }
    }

    /// How far to read, so that no byte behind the answer is taken: `Stored` has five and a refusal six.
    fn end(&self) -> usize {
        if self.have < 5 { 5 } else { self.bytes.len() }
    }

    /// The answer, or `None` for a close or a broken frame. Nothing is lost if this is dropped.
    async fn next(&mut self) -> Option<SpoolToSession> {
        loop {
            match SpoolToSession::read(&self.bytes[..self.have], &mut self.budget) {
                Ok(Some((answer, _))) => return Some(answer),
                Ok(None) => {}
                Err(_) => return None,
            }
            let end = self.end();
            match self.stream.read(&mut self.bytes[self.have..end]).await {
                Ok(0) | Err(_) => return None,
                Ok(read) => self.have += read,
            }
        }
    }

    /// Whether a byte or a close has come. What it reads is kept for [`Self::next`]. It asks the system: tokio hears of a byte only when the runtime has looked,
    /// and that can be after `Commit`.
    fn has_begun(&mut self) -> bool {
        let Ok(twin) = self.stream.as_ref().as_fd().try_clone_to_owned() else {
            return true;
        };
        let end = self.end();
        match StdStream::from(twin).read(&mut self.bytes[self.have..end]) {
            Err(error) if error.kind() == ErrorKind::WouldBlock => self.have > 0,
            Err(_) | Ok(0) => true,
            Ok(read) => {
                self.have += read;
                true
            }
        }
    }
}

#[cfg(test)]
mod tests;
