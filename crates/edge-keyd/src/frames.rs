//! The bytes of a request and of an answer: the frames of SCR-051, Part 2, of SCR-057 and of SCR-084.

use std::io;

use inkfold_evp::{
    Budget as FrameBudget, DkimSignatures, FrameError, KeydToOut, KeydToSession, KeydToSpool,
    LinkSignature, OutToKeyd, SealSignature, SessionToKeyd, SignDkim, SignLink, SignSeal, SignTls,
    SpoolToKeyd, TlsSignature,
};
use inkfold_obs::Redacted;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::callers::Role;
use crate::limits::Budget;
use crate::serve::{Answer, Frames, Refusal, Request, Unreadable};

/// The most bytes that one request of `role` takes. Not the crate's own `LARGEST_FRAME`, which is that of the vault
/// link.
pub fn largest_request(role: Role) -> usize {
    match role {
        Role::EdgeSmtpd => SessionToKeyd::LARGEST_FRAME,
        Role::EdgeOut => OutToKeyd::LARGEST_FRAME,
        Role::EdgeSpool => SpoolToKeyd::LARGEST_FRAME,
    }
}

/// The frames between this daemon and `edge-smtpd` (SCR-051), `edge-out` (SCR-057) or `edge-spool` (SCR-084).
pub struct IpcFrames;

impl Frames for IpcFrames {
    /// Reads in three steps, so that a bad length is refused after 4 bytes and an unknown type after 5.
    async fn read(
        &self,
        role: Role,
        stream: &mut (impl AsyncRead + Unpin + Send),
        mut budget: Budget,
    ) -> Result<Request, Unreadable> {
        let mut header = [0; 5];
        stream.read_exact(&mut header[..4]).await?;
        let [a, b, c, d, _] = header;
        let len = usize::try_from(u32::from_be_bytes([a, b, c, d])).unwrap_or(usize::MAX);
        let end = len.saturating_add(4);
        budget.charge(end)?;
        request(role, &header[..4])?;
        stream.read_exact(&mut header[4..]).await?;
        request(role, &header)?;
        // The length is paid for and within the limits of this role and type, so only now memory is taken for it.
        let mut frame = header.to_vec();
        frame.resize(end, 0);
        let rest = frame.get_mut(5..).ok_or(Unreadable::Broken)?;
        stream.read_exact(rest).await?;
        request(role, &frame)?.ok_or(Unreadable::Broken)
    }

    async fn write(
        &self,
        stream: &mut (impl AsyncWrite + Unpin + Send),
        answer: &Answer,
    ) -> io::Result<()> {
        let mut bytes = Vec::new();
        match answer {
            Answer::TlsSignature(signature) => KeydToSession::TlsSignature(TlsSignature {
                signature: signature.expose_redacted(),
            })
            .write(&mut bytes),
            Answer::SealSignature(signature) => {
                let mut edge_sig = [[0; 32]; 2];
                // Both have 64 bytes by their types.
                edge_sig
                    .as_flattened_mut()
                    .copy_from_slice(signature.expose_redacted());
                KeydToSession::SealSignature(SealSignature { edge_sig }).write(&mut bytes)
            }
            Answer::DkimSignatures(fields) => KeydToOut::DkimSignatures(DkimSignatures {
                fields: fields.expose_redacted(),
            })
            .write(&mut bytes),
            Answer::LinkSignature(signature) => {
                let mut halves = [[0; 32]; 2];
                halves
                    .as_flattened_mut()
                    .copy_from_slice(signature.expose_redacted());
                KeydToSpool::LinkSignature(LinkSignature { signature: halves }).write(&mut bytes)
            }
            // It has the same bytes for every role.
            Answer::Refused(refusal) => KeydToSession::Refused(match refusal {
                Refusal::NotAllowed => inkfold_evp::Refusal::NotAllowed,
                Refusal::OverLimit => inkfold_evp::Refusal::OverLimit,
                Refusal::WrongValue => inkfold_evp::Refusal::WrongValue,
                Refusal::Failed => inkfold_evp::Refusal::Failed,
            })
            .write(&mut bytes),
        }
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        stream.write_all(&bytes).await?;
        stream.flush().await
    }
}

/// The request that `bytes` begin with, or `None` if more bytes are needed. The role picks the reader.
fn request(role: Role, bytes: &[u8]) -> Result<Option<Request>, Unreadable> {
    let mut budget = FrameBudget::new(largest_request(role));
    let read = match role {
        Role::EdgeSmtpd => SessionToKeyd::read(bytes, &mut budget).map(|read| {
            read.map(|(frame, _)| match frame {
                SessionToKeyd::SignTls(frame) => sign_tls(&frame),
                SessionToKeyd::SignSeal(frame) => sign_seal(frame),
            })
        }),
        Role::EdgeOut => OutToKeyd::read(bytes, &mut budget).map(|read| {
            read.map(|(frame, _)| match frame {
                OutToKeyd::SignTls(frame) => sign_tls(&frame),
                OutToKeyd::SignSeal(frame) => sign_seal(frame),
                OutToKeyd::SignDkim(frame) => sign_dkim(&frame),
            })
        }),
        Role::EdgeSpool => SpoolToKeyd::read(bytes, &mut budget).map(|read| {
            read.map(|(frame, _)| match frame {
                SpoolToKeyd::SignLink(frame) => sign_link(&frame),
            })
        }),
    };
    read.map_err(|_: FrameError| Unreadable::Broken)
}

fn sign_tls(frame: &SignTls<'_>) -> Request {
    Request::SignTls {
        scheme: frame.scheme,
        transcript_hash: Redacted::new(frame.transcript_hash.to_vec()),
    }
}

fn sign_link(frame: &SignLink<'_>) -> Request {
    Request::SignLink {
        transcript_hash: Redacted::new(frame.transcript_hash.to_vec()),
    }
}

fn sign_seal(frame: SignSeal) -> Request {
    Request::SignSeal {
        seal_epoch: frame.seal_epoch,
        digest: Redacted::new(frame.digest),
    }
}

fn sign_dkim(frame: &SignDkim<'_>) -> Request {
    Request::SignDkim {
        domain: Redacted::new(frame.domain.to_vec()),
        body_hash: Redacted::new(frame.body_hash),
        fields: Redacted::new(frame.fields.to_vec()),
    }
}
