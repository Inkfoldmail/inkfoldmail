//! The signature of port 25 in a TLS 1.3 handshake (SCR-051, Part 2). The key is in `edge-keyd`: this module sends it
//! the hash of the handshake, waits for the answer with one limit, and gives the signature to `rustls`.
//!
//! **Not reviewed by a cryptographer.**
//!
//! `rustls` calls the signer and waits, so it runs on the handshake's own thread (card T12c2a, ruling 4).

use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use inkfold_evp::{Budget, KeydToSession, Refusal, SessionToKeyd, SignTls};
use rustls::sign::{Signer, SigningKey};
use rustls::{Error, OtherError, SignatureAlgorithm, SignatureScheme};

/// What stands before the hash in the server's text (RFC 8446, 4.4.3): 64 of these bytes, then the words.
const PADDING: [u8; 64] = [0x20; 64];
const SERVER: &[u8] = b"TLS 1.3, server CertificateVerify\0";

/// The one scheme: the key is ECDSA P-256 (T13, D-5).
const SCHEME: SignatureScheme = SignatureScheme::ECDSA_NISTP256_SHA256;

/// The signer of one handshake. It holds no key, and one stream, which the first signature takes.
#[derive(Clone)]
pub struct LinkSigner(Arc<Asking>);

struct Asking {
    stream: Mutex<Option<UnixStream>>,
    limit: Duration,
    /// The end of the handshake: no wait goes past it (ruling 4b).
    end: Instant,
}

impl LinkSigner {
    /// `daemon` is connected, in blocking mode, and its other side's UID is checked.
    pub fn new(daemon: UnixStream, limit: Duration, end: Instant) -> Self {
        Self(Arc::new(Asking {
            stream: Mutex::new(Some(daemon)),
            limit,
            end,
        }))
    }
}

impl fmt::Debug for LinkSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinkSigner")
    }
}

impl SigningKey for LinkSigner {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SCHEME)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl Signer for LinkSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        // Taken out first, whatever comes: one connection has one request. It is closed at the end of this call.
        let stream = self
            .0
            .stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let left = self.0.end.saturating_duration_since(Instant::now());
        stream
            .ok_or(SignFailed::NoStream)
            .and_then(|stream| ask(&stream, message, self.0.limit.min(left)))
            .map_err(|failed| Error::Other(OtherError(Arc::new(failed))))
    }

    fn scheme(&self) -> SignatureScheme {
        SCHEME
    }
}

/// Why there is no signature. No variant has a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignFailed {
    /// The stream was used already.
    NoStream,
    /// Not the server's text, or no hash of 32 or 48 bytes. No byte was sent.
    Message,
    /// The daemon's code 1.
    NotAllowed,
    /// The daemon's code 2.
    OverLimit,
    /// The daemon's code 3.
    WrongValue,
    /// The daemon's code 4.
    DaemonFailed,
    /// Another or a broken frame, or a byte too many.
    Answer,
    /// The stream ended or failed before the whole answer.
    Closed,
    /// The limit was over.
    Late,
}

impl fmt::Display for SignFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoStream => "no connection to the key daemon",
            Self::Message => "not the text of a server",
            Self::NotAllowed => "the key daemon does not allow this request",
            Self::OverLimit => "the key daemon has had too many requests",
            Self::WrongValue => "the key daemon refused the hash",
            Self::DaemonFailed => "the key daemon failed",
            Self::Answer => "a wrong answer from the key daemon",
            Self::Closed => "the key daemon closed the connection",
            Self::Late => "the key daemon took too long",
        })
    }
}

impl std::error::Error for SignFailed {}

/// The hash in the server's text. Nothing else is ever sent to be signed.
fn transcript_hash(message: &[u8]) -> Option<&[u8]> {
    let hash = message.strip_prefix(&PADDING)?.strip_prefix(SERVER)?;
    matches!(hash.len(), 32 | 48).then_some(hash)
}

/// One request and its answer, all within `limit`.
fn ask(mut stream: &UnixStream, message: &[u8], limit: Duration) -> Result<Vec<u8>, SignFailed> {
    let transcript_hash = transcript_hash(message).ok_or(SignFailed::Message)?;
    let mut request = Vec::with_capacity(SessionToKeyd::LARGEST_FRAME);
    SessionToKeyd::SignTls(SignTls {
        scheme: u16::from(SCHEME),
        transcript_hash,
    })
    .write(&mut request)
    .map_err(|_| SignFailed::Message)?;

    let start = Instant::now();
    let left = || limit.saturating_sub(start.elapsed());
    let mut rest = &*request;
    while !rest.is_empty() {
        let written = within(left, |left| {
            stream.set_write_timeout(Some(left))?;
            stream.write(rest)
        })?;
        rest = rest.get(written..).unwrap_or_default();
    }

    // One byte more than the largest answer shows a byte too many.
    let mut answer = [0; KeydToSession::LARGEST_FRAME + 1];
    let mut arrived = 0;
    loop {
        arrived += within(left, |left| {
            stream.set_read_timeout(Some(left))?;
            stream.read(answer.get_mut(arrived..).unwrap_or_default())
        })?;
        let bytes = answer.get(..arrived).unwrap_or_default();
        let mut budget = Budget::new(KeydToSession::LARGEST_FRAME);
        match KeydToSession::read(bytes, &mut budget) {
            Ok(None) => {}
            Ok(Some((frame, taken))) if taken == arrived => return signature(&frame),
            _ => return Err(SignFailed::Answer),
        }
    }
}

fn signature(answer: &KeydToSession<'_>) -> Result<Vec<u8>, SignFailed> {
    Err(match answer {
        KeydToSession::TlsSignature(frame) => return Ok(frame.signature.to_vec()),
        KeydToSession::SealSignature(_) => SignFailed::Answer,
        KeydToSession::Refused(Refusal::NotAllowed) => SignFailed::NotAllowed,
        KeydToSession::Refused(Refusal::OverLimit) => SignFailed::OverLimit,
        KeydToSession::Refused(Refusal::WrongValue) => SignFailed::WrongValue,
        KeydToSession::Refused(Refusal::Failed) => SignFailed::DaemonFailed,
    })
}

/// One write or read of at least one byte, which gets the time that is `left`: worked out anew before each call, also
/// after one that was interrupted, and never zero.
fn within(
    left: impl Fn() -> Duration,
    mut call: impl FnMut(Duration) -> io::Result<usize>,
) -> Result<usize, SignFailed> {
    loop {
        let left = left();
        if left.is_zero() {
            return Err(SignFailed::Late);
        }
        match call(left) {
            Ok(0) => return Err(SignFailed::Closed),
            Ok(count) => return Ok(count),
            Err(error) => match error.kind() {
                io::ErrorKind::Interrupted => {}
                // Which of the two it is depends on the system.
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
                    return Err(SignFailed::Late);
                }
                _ => return Err(SignFailed::Closed),
            },
        }
    }
}

#[cfg(test)]
mod tests;
