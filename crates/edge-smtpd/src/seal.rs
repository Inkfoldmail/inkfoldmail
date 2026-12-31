//! Asks `edge-keyd` for the edge seal of one record (SCR-051, Part 2; SCR-059, S6). One request, one answer, and it
//! never asks twice. It logs nothing.

use std::io::{ErrorKind, Read};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream as StdStream;
use std::path::Path;
use std::time::Duration;

use inkfold_evp::{
    Budget, EdgeSig, KeydToSession, Refusal, SealSignature, SessionToKeyd, SignSeal,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::timeout;

/// There is no seal. The connection is closed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NoSeal {
    /// Not reached in time, or another UID is there.
    Absent,
    Refused(Refusal),
    Late,
    /// A close, a broken frame, or an answer to no request or to another.
    Broken,
}

/// A connection to `edge-keyd` on which nothing is open.
pub struct Keyd(UnixStream);

/// Connects, and writes nothing to a peer that does not have the daemon's `uid`.
///
/// # Errors
///
/// [`NoSeal::Absent`].
pub async fn connect(path: &Path, uid: u32, limit: Duration) -> Result<Keyd, NoSeal> {
    let Ok(Ok(stream)) = timeout(limit, UnixStream::connect(path)).await else {
        return Err(NoSeal::Absent);
    };
    if !stream.peer_cred().is_ok_and(|peer| peer.uid() == uid) {
        return Err(NoSeal::Absent);
    }
    Ok(Keyd(stream))
}

impl Keyd {
    /// The seal over `digest`, within `limit`. The connection comes back with a whole, right answer only: after any
    /// other end, and when the future is dropped, it is closed, so no later request can read an answer to this one
    /// (SCR-051, section 6).
    ///
    /// # Errors
    ///
    /// Any [`NoSeal`] but `Absent`.
    pub async fn seal(
        mut self,
        seal_epoch: u32,
        digest: [u8; 32],
        limit: Duration,
    ) -> Result<(Self, EdgeSig), NoSeal> {
        let request = SessionToKeyd::SignSeal(SignSeal { seal_epoch, digest });
        match timeout(limit, self.ask(request)).await {
            Ok(said) => said.map(|sig| (self, sig)),
            Err(_) => Err(NoSeal::Late),
        }
    }

    async fn ask(&mut self, request: SessionToKeyd<'_>) -> Result<EdgeSig, NoSeal> {
        // What waits here is an answer to no request.
        if !self.is_quiet() {
            return Err(NoSeal::Broken);
        }
        let mut frame = Vec::new();
        request.write(&mut frame).map_err(|_| NoSeal::Broken)?;
        self.0.write_all(&frame).await.map_err(|_| NoSeal::Broken)?;

        // Never a byte more than the frame: what comes behind it stays in the socket, for the look below.
        let mut bytes = [0; KeydToSession::LARGEST_FRAME];
        let mut budget = Budget::new(KeydToSession::LARGEST_FRAME);
        let (head, body) = bytes.split_at_mut(4);
        self.0.read_exact(head).await.map_err(|_| NoSeal::Broken)?;
        // Refuses a `len` above the largest, which therefore fits `body`.
        KeydToSession::read(head, &mut budget).map_err(|_| NoSeal::Broken)?;
        let len = head.first_chunk().map(|len| u32::from_be_bytes(*len));
        let len = len.and_then(|len| usize::try_from(len).ok());
        let body = len.and_then(|len| body.get_mut(..len));
        let body = body.ok_or(NoSeal::Broken)?;
        self.0.read_exact(body).await.map_err(|_| NoSeal::Broken)?;
        let end = 4 + body.len();
        let edge_sig = match KeydToSession::read(&bytes[..end], &mut budget) {
            Ok(Some((KeydToSession::SealSignature(SealSignature { edge_sig }), _))) => edge_sig,
            Ok(Some((KeydToSession::Refused(code), _))) => return Err(NoSeal::Refused(code)),
            _ => return Err(NoSeal::Broken),
        };
        if !self.is_quiet() {
            return Err(NoSeal::Broken);
        }
        Ok(EdgeSig { edge_sig })
    }

    /// One read that does not wait: whether nothing has come and the connection is open. It asks the system: tokio
    /// hears of a byte only when the runtime has looked. A byte that it takes is of no use: the connection closes.
    fn is_quiet(&self) -> bool {
        let Ok(twin) = self.0.as_fd().try_clone_to_owned() else {
            return false;
        };
        let read = StdStream::from(twin).read(&mut [0]);
        matches!(read, Err(error) if error.kind() == ErrorKind::WouldBlock)
    }
}

#[cfg(test)]
mod tests;
