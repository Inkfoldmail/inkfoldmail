//! The signature of the edge in the TLS handshake with the vault (SCR-084). The key is in `edge-keyd`: this module sends
//! it the hash of the handshake, waits for the answer with one limit, and gives the signature to `rustls`.
//!
//! **Not reviewed by a cryptographer.**
//!
//! `rustls` calls the signer and waits, so the one thread of `edge-spool` stands still for as long as the limit lets it.

use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use inkfold_evp::{Budget, KeydToSpool, Refusal, SignLink, SpoolToKeyd};
use rustls::sign::{Signer, SigningKey};
use rustls::{Error, OtherError, SignatureAlgorithm, SignatureScheme};

/// What stands before the hash in the client's text (RFC 8446, 4.4.3): 64 of these bytes, then the words.
const PADDING: [u8; 64] = [0x20; 64];
const CLIENT: &[u8] = b"TLS 1.3, client CertificateVerify\0";

/// The link's key, which is in `edge-keyd`. It holds no key, and a stream only during a handshake.
pub struct LinkSigner {
    place: Arc<Mutex<Place>>,
    limit: Duration,
}

/// The place for one stream.
#[derive(Default)]
struct Place {
    stream: Option<UnixStream>,
    /// How many streams were handed over. It tells a [`Handed`] whether the stream there is its own.
    handed: u64,
}

/// Nothing panics while it holds the lock, and nothing waits.
fn lock(place: &Mutex<Place>) -> MutexGuard<'_, Place> {
    place.lock().unwrap_or_else(PoisonError::into_inner)
}

impl LinkSigner {
    /// `limit` is `S` of SCR-084, [`inkfold_evp::SIGN_LINK_WAIT`].
    pub fn new(limit: Duration) -> Self {
        Self {
            place: Arc::default(),
            limit,
        }
    }

    /// Before each handshake: `daemon` is connected, in blocking mode, and its other side's UID is checked.
    /// A stream that is still there is closed.
    pub fn hand(&self, daemon: UnixStream) -> Handed<'_> {
        let mut place = lock(&self.place);
        place.stream = Some(daemon);
        place.handed = place.handed.wrapping_add(1);
        Handed {
            signer: self,
            own: place.handed,
        }
    }
}

/// As long as it lives, the signer may use the stream. Its `Drop` closes a stream that was not used.
#[must_use]
pub struct Handed<'a> {
    signer: &'a LinkSigner,
    own: u64,
}

/// The future of an attempt holds it, and may move to another thread.
const _: () = {
    const fn is_send<T: Send>() {}
    is_send::<Handed<'_>>();
};

impl Drop for Handed<'_> {
    fn drop(&mut self) {
        let mut place = lock(&self.signer.place);
        // A later attempt may have put its own stream there.
        if place.handed == self.own {
            place.stream = None;
        }
    }
}

impl SigningKey for LinkSigner {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&SignatureScheme::ED25519).then(|| {
            Box::new(Asking {
                place: Arc::clone(&self.place),
                limit: self.limit,
            }) as Box<dyn Signer>
        })
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

impl fmt::Debug for LinkSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinkSigner")
    }
}

/// What `rustls` gets for one handshake.
struct Asking {
    place: Arc<Mutex<Place>>,
    limit: Duration,
}

impl fmt::Debug for Asking {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Asking")
    }
}

impl Signer for Asking {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        // Taken out first, whatever comes: one connection has one request. It is closed at the end of this call.
        let stream = lock(&self.place).stream.take();
        stream
            .ok_or(SignFailed::NoStream)
            .and_then(|stream| ask(&stream, message, self.limit))
            .map_err(|failed| Error::Other(OtherError(Arc::new(failed))))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// Why there is no signature. No variant has a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignFailed {
    /// No stream was handed over for this handshake, or it was used already.
    NoStream,
    /// Not the client's text, or no hash of 32 or 48 bytes. No byte was sent.
    Message,
    /// The daemon's code 2.
    OverLimit,
    /// The daemon's code 3.
    WrongValue,
    /// The daemon's code 4.
    DaemonFailed,
    /// Another or a broken frame, a byte too many, or code 1, which the daemon never sends here.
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
            Self::Message => "not the text of a client",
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

/// The hash in the client's text. Nothing else is ever sent to be signed.
fn transcript_hash(message: &[u8]) -> Option<&[u8]> {
    let hash = message.strip_prefix(&PADDING)?.strip_prefix(CLIENT)?;
    matches!(hash.len(), 32 | 48).then_some(hash)
}

/// One request and its answer, all within `limit`.
fn ask(mut stream: &UnixStream, message: &[u8], limit: Duration) -> Result<Vec<u8>, SignFailed> {
    let transcript_hash = transcript_hash(message).ok_or(SignFailed::Message)?;
    let mut request = Vec::with_capacity(SpoolToKeyd::LARGEST_FRAME);
    SpoolToKeyd::SignLink(SignLink { transcript_hash })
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
    let mut answer = [0; KeydToSpool::LARGEST_FRAME + 1];
    let mut arrived = 0;
    loop {
        arrived += within(left, |left| {
            stream.set_read_timeout(Some(left))?;
            stream.read(answer.get_mut(arrived..).unwrap_or_default())
        })?;
        let bytes = answer.get(..arrived).unwrap_or_default();
        let mut budget = Budget::new(KeydToSpool::LARGEST_FRAME);
        match KeydToSpool::read(bytes, &mut budget) {
            Ok(None) => {}
            Ok(Some((frame, taken))) if taken == arrived => return signature(&frame),
            _ => return Err(SignFailed::Answer),
        }
    }
}

fn signature(answer: &KeydToSpool) -> Result<Vec<u8>, SignFailed> {
    Err(match answer {
        KeydToSpool::LinkSignature(frame) => return Ok(frame.signature.concat()),
        KeydToSpool::Refused(Refusal::OverLimit) => SignFailed::OverLimit,
        KeydToSpool::Refused(Refusal::WrongValue) => SignFailed::WrongValue,
        KeydToSpool::Refused(Refusal::Failed) => SignFailed::DaemonFailed,
        KeydToSpool::Refused(Refusal::NotAllowed) => SignFailed::Answer,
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
