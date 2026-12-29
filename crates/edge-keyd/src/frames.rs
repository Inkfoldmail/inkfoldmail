//! The bytes of a request and of an answer: the frames of SCR-051, Part 2.

use std::io;

use inkfold_evp::{Budget as FrameBudget, KeydToSession, SessionToKeyd, SignTls, TlsSignature};
use inkfold_obs::Redacted;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::limits::Budget;
use crate::serve::{Answer, Frames, Refusal, Request, Unreadable};

/// The most bytes that one request takes. Not the crate's own `LARGEST_FRAME`, which is that of the vault link.
pub const LARGEST_REQUEST: usize = SessionToKeyd::LARGEST_FRAME;

/// The frames between a session of `edge-smtpd` and this daemon.
pub struct IpcFrames;

impl Frames for IpcFrames {
    /// Reads in three steps, so that a bad length is refused after 4 bytes and an unknown type after 5.
    async fn read(
        &self,
        stream: &mut (impl AsyncRead + Unpin + Send),
        mut budget: Budget,
    ) -> Result<Request, Unreadable> {
        let mut frame = [0; LARGEST_REQUEST];
        stream.read_exact(&mut frame[..4]).await?;
        let [a, b, c, d, ..] = frame;
        let len = usize::try_from(u32::from_be_bytes([a, b, c, d])).unwrap_or(usize::MAX);
        let end = len.saturating_add(4);
        budget.charge(end)?;
        request(&frame[..4])?;
        stream.read_exact(&mut frame[4..5]).await?;
        request(&frame[..5])?;
        let rest = frame.get_mut(5..end).ok_or(Unreadable::Broken)?;
        stream.read_exact(rest).await?;
        let whole = frame.get(..end).ok_or(Unreadable::Broken)?;
        request(whole)?.ok_or(Unreadable::Broken)
    }

    async fn write(
        &self,
        stream: &mut (impl AsyncWrite + Unpin + Send),
        answer: &Answer,
    ) -> io::Result<()> {
        let frame = match answer {
            Answer::TlsSignature(signature) => KeydToSession::TlsSignature(TlsSignature {
                signature: signature.expose_redacted(),
            }),
            Answer::Refused(refusal) => KeydToSession::Refused(match refusal {
                Refusal::NotAllowed => inkfold_evp::Refusal::NotAllowed,
                Refusal::OverLimit => inkfold_evp::Refusal::OverLimit,
                Refusal::WrongValue => inkfold_evp::Refusal::WrongValue,
                Refusal::Failed => inkfold_evp::Refusal::Failed,
            }),
        };
        let mut bytes = Vec::new();
        frame
            .write(&mut bytes)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        stream.write_all(&bytes).await?;
        stream.flush().await
    }
}

/// The request that `bytes` begin with, or `None` if more bytes are needed.
fn request(bytes: &[u8]) -> Result<Option<Request>, Unreadable> {
    let read = SessionToKeyd::read(bytes, &mut FrameBudget::new(LARGEST_REQUEST))
        .map_err(|_| Unreadable::Broken)?;
    Ok(read.map(|(frame, _)| match frame {
        SessionToKeyd::SignTls(SignTls {
            scheme,
            transcript_hash,
        }) => Request::SignTls {
            scheme,
            transcript_hash: Redacted::new(transcript_hash.to_vec()),
        },
        SessionToKeyd::SignSeal(frame) => Request::SignSeal {
            seal_epoch: frame.seal_epoch,
        },
    }))
}
