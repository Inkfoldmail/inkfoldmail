//! Seals one message into a body of a length that the caller names, in two steps (SCR-138; SCR-056,
//! decision 3). **Not reviewed by a cryptographer.** The same text stands here and in the request:
//!
//! ```text
//! pkesk ‖ body, with the body: d2 ff u32 ‖ 02 cipher mode chunk ‖ salt ‖ chunks with tags ‖ final tag
//! inside:                      cb ff u32 ‖ 62 00 00000000 ‖ message ‖ d5 ff u32 ‖ pad
//! ```
//!
//! The library takes its input from a buffer of ours, as in `staging`: it is asked for output only
//! when a whole chunk is held or after the end is marked. The pad is drawn into that buffer a piece at
//! a time and is never held whole.

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};

use pgp::composed::{RawSessionKey, SignedPublicSubKey};
use pgp::crypto::aead::StreamEncryptor;
use pgp::packet::{PacketTrait, PublicKeyEncryptedSessionKey, SymEncryptedProtectedData};
use rand::TryRng;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use zeroize::Zeroizing;

use crate::message::{CHUNK, CIPHER, MODE, check_random, encrypt_error};
use crate::staging::{Plaintext, Source};
use crate::{Certificate, Error, Subkey};

/// The plaintext of one chunk, in bytes.
const PLAIN: usize = CHUNK.as_byte_size() as usize;
const TAG: u64 = 16;
/// One chunk with its tag.
const SEALED: usize = PLAIN + TAG as usize;
/// The body around its chunks: 6 bytes of packet header, 4 of version and algorithms, 32 of salt and
/// the final tag.
const AROUND: u64 = 58;
/// What stands inside beside the message and the pad: two packet headers of 6 bytes and the 6 bytes of
/// fields of the literal packet.
const FRAMING: u64 = 18;
/// The most that the body's 5-octet length can say, and its header.
const LARGEST_BODY: u64 = 6 + u32::MAX as u64;

type Key = Zeroizing<[u8; 32]>;
/// Fills a part of the pad. The system's generator everywhere but in tests.
type PadSource = Box<dyn FnMut(&mut [u8]) -> Result<(), Error> + Send>;

/// The length of the body that holds `inside` bytes of plaintext.
fn body_of(inside: u64) -> Option<u64> {
    inside
        .div_ceil(PLAIN as u64)
        .checked_mul(TAG)?
        .checked_add(inside)?
        .checked_add(AROUND)
}

/// The length of the pad, or `None` if no body of `body` bytes holds a message of `message` bytes.
fn pad_of(message: u64, body: u64) -> Option<u64> {
    if body > LARGEST_BODY {
        return None;
    }
    let chunks = body.checked_sub(AROUND)?;
    let tags = chunks.div_ceil(SEALED as u64).checked_mul(TAG)?;
    let inside = chunks.checked_sub(tags)?;
    // Some lengths are no body's: a last chunk that would be a tag alone.
    if body_of(inside)? != body {
        return None;
    }
    inside.checked_sub(FRAMING)?.checked_sub(message)
}

/// The length of the smallest body for a message of `message` bytes (an empty pad). `None` if the sum
/// does not fit.
///
/// **A body of this length shows the length of the message.** The length that [`seal_message`] is given
/// must be a bucket size from `inkfold-envelope`, which takes this number (SCR-138, P10).
#[must_use]
pub fn smallest_body(message: u64) -> Option<u64> {
    body_of(message.checked_add(FRAMING)?)
}

/// Step one of sealing: draws the session key and the salt, and encrypts the session key to the
/// ML-KEM-768+X25519 subkey of `certificate`, with `compat_x25519` also to its X25519 subkey.
///
/// `message` is the length of the message, and `body` the length that the encrypted body (`seipd`) will
/// have. **`body` must be a bucket size from `inkfold-envelope`** (SCR-138, P10): this crate does not
/// know the sizes.
///
/// **This does not check whether the key has expired. The caller must, before the call** (B5.2, INV-6).
/// This crate has no clock. Which expiry counts is open (SCR-019).
///
/// # Errors
/// In this order: [`Error::Target`] if no body of `body` bytes holds `message` bytes,
/// [`Error::NoSubkey`], [`Error::RandomSource`]. [`Error::Encrypt`].
pub fn seal_message(
    certificate: &Certificate,
    compat_x25519: bool,
    message: u64,
    body: u64,
) -> Result<PreparedBody, Error> {
    let pad = pad_of(message, body).ok_or(Error::Target)?;
    let mut subkeys = vec![certificate.subkey(Subkey::MlKem768X25519)?];
    if compat_x25519 {
        subkeys.push(certificate.subkey(Subkey::X25519)?);
    }
    check_random(&mut SysRng)?;
    let mut key = Key::default();
    let mut salt = [0; 32];
    for secret in [key.as_mut_slice(), &mut salt] {
        SysRng
            .try_fill_bytes(secret)
            .map_err(|_| Error::RandomSource)?;
    }
    let draw: PadSource =
        Box::new(|out| SysRng.try_fill_bytes(out).map_err(|_| Error::RandomSource));
    PreparedBody::new(&subkeys, Lengths { message, body, pad }, &key, salt, draw)
}

#[derive(Clone, Copy)]
struct Lengths {
    message: u64,
    body: u64,
    pad: u64,
}

/// What the two steps and the writers hold. The cipher holds what it derived from the session key.
struct Sealing {
    plaintext: Plaintext,
    cipher: StreamEncryptor<Plaintext>,
    lengths: Lengths,
    salt: [u8; 32],
    /// Bytes of the message taken.
    came: u64,
    /// Bytes of the body given out.
    written: u64,
    draw: PadSource,
}

impl Sealing {
    /// The body's header, before anything else of the body.
    fn start(&mut self, seipd: &mut Vec<u8>) -> Result<(), Error> {
        if self.written != 0 {
            return Ok(());
        }
        let length = self
            .lengths
            .body
            .checked_sub(6)
            .and_then(|length| u32::try_from(length).ok())
            .ok_or(Error::Encrypt)?;
        let start = seipd.len();
        seipd.extend_from_slice(&[0xd2, 0xff]);
        seipd.extend_from_slice(&length.to_be_bytes());
        seipd.extend_from_slice(&[2, u8::from(CIPHER), u8::from(MODE), u8::from(CHUNK)]);
        seipd.extend_from_slice(&self.salt);
        self.count(start, seipd);
        Ok(())
    }

    fn count(&mut self, start: usize, seipd: &[u8]) {
        let new = seipd.len().saturating_sub(start) as u64;
        self.written = self.written.saturating_add(new);
    }

    /// Puts as much of `bytes` into the chunk as it has room for, and returns the rest.
    fn take_in<'b>(&self, bytes: &'b [u8]) -> &'b [u8] {
        self.plaintext.lock().take_in(bytes, PLAIN)
    }

    fn room(&self) -> usize {
        PLAIN.saturating_sub(self.plaintext.lock().held())
    }

    /// The chunk that is held, which must be whole, with its tag.
    fn chunk(&mut self, seipd: &mut Vec<u8>) -> Result<(), Error> {
        let start = seipd.len();
        seipd.resize(start.saturating_add(SEALED), 0);
        let out = seipd.get_mut(start..).ok_or(Error::Encrypt)?;
        self.cipher.read_exact(out).map_err(|_| Error::Encrypt)?;
        self.count(start, seipd);
        Ok(())
    }

    /// Takes `bytes` and appends every chunk that is full now.
    fn feed(&mut self, mut bytes: &[u8], seipd: &mut Vec<u8>) -> Result<(), Error> {
        while !bytes.is_empty() {
            bytes = self.take_in(bytes);
            if self.room() == 0 {
                self.chunk(seipd)?;
            }
        }
        Ok(())
    }

    /// The last chunk and the final tag.
    fn finish(mut self, seipd: &mut Vec<u8>) -> Result<(), Error> {
        self.plaintext.lock().ended = true;
        let start = seipd.len();
        self.cipher.read_to_end(seipd).map_err(|_| Error::Encrypt)?;
        self.count(start, seipd);
        if self.written == self.lengths.body {
            Ok(())
        } else {
            Err(Error::Encrypt)
        }
    }
}

/// Step one is done: `pkesk` is ready, and no byte of the body. It seals one body, once. It holds what
/// was derived from the session key; dropping it wipes our copy.
#[must_use]
pub struct PreparedBody {
    pkesk: Vec<u8>,
    sealing: Sealing,
}

impl PreparedBody {
    /// Never public: a key or a salt that a caller chose could encrypt two bodies.
    fn new(
        subkeys: &[&SignedPublicSubKey],
        lengths: Lengths,
        key: &Key,
        salt: [u8; 32],
        draw: PadSource,
    ) -> Result<Self, Error> {
        // The session-key packets are the one place where the library draws, and it cannot fail there.
        let mut random = UnwrapErr(SysRng);
        let session_key = RawSessionKey::from(key.as_slice());
        let mut pkesk = Vec::new();
        for &subkey in subkeys {
            PublicKeyEncryptedSessionKey::from_session_key_v6(
                &mut random,
                &session_key,
                subkey,
                false,
            )
            .and_then(|packet| packet.to_writer_with_header(&mut pkesk))
            .map_err(encrypt_error)?;
        }
        let plaintext = Plaintext(Arc::new(Mutex::new(Source::new(PLAIN))));
        let cipher = SymEncryptedProtectedData::encrypt_seipdv2_stream(
            CIPHER,
            MODE,
            CHUNK,
            key.as_slice(),
            salt,
            plaintext.clone(),
        )
        .map_err(|_| Error::Encrypt)?;
        Ok(Self {
            pkesk,
            sealing: Sealing {
                plaintext,
                cipher,
                lengths,
                salt,
                came: 0,
                written: 0,
                draw,
            },
        })
    }

    /// The session-key packets. They stand before the body.
    #[must_use]
    pub fn pkesk(&self) -> &[u8] {
        &self.pkesk
    }

    /// Step two, fed by the caller.
    ///
    /// # Errors
    /// [`Error::Encrypt`].
    pub fn writer(self) -> Result<BodyWriter, Error> {
        let sealing = self.sealing;
        let length = sealing
            .lengths
            .message
            .checked_add(6)
            .and_then(|length| u32::try_from(length).ok())
            .ok_or(Error::Encrypt)?;
        // Binary, no file name, a date of zero (RFC 9580, 5.9).
        let [a, b, c, d] = length.to_be_bytes();
        let header = [0xcb, 0xff, a, b, c, d, b'b', 0, 0, 0, 0, 0];
        // Far less than a chunk, so nothing is left over.
        sealing.take_in(&header);
        Ok(BodyWriter { sealing })
    }

    /// Step two in one call: reads `message` to its end into a buffer of ours and writes the body.
    ///
    /// # Errors
    /// [`Error::Io`] for the reader or the writer, and the errors of [`BodyWriter`] and [`BodyTail`].
    /// On any error, throw away what was written to `seipd`.
    pub fn write_body(self, mut message: impl Read, seipd: &mut impl Write) -> Result<(), Error> {
        let mut writer = self.writer()?;
        let mut piece = Zeroizing::new(vec![0; PLAIN]);
        let mut ready = Vec::new();
        loop {
            let count = match message.read(&mut piece) {
                Ok(0) => break,
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(Error::Io(error.kind())),
            };
            let read = piece
                .get(..count)
                .ok_or(Error::Io(io::ErrorKind::InvalidData))?;
            writer = writer.write(read, &mut ready)?;
            hand_on(&mut ready, seipd)?;
        }
        let mut tail = Some(writer.end()?);
        while let Some(next) = tail {
            tail = next.next(&mut ready)?;
            hand_on(&mut ready, seipd)?;
        }
        seipd.flush().map_err(|error| Error::Io(error.kind()))
    }
}

fn hand_on(ready: &mut Vec<u8>, seipd: &mut impl Write) -> Result<(), Error> {
    seipd
        .write_all(ready)
        .map_err(|error| Error::Io(error.kind()))?;
    ready.clear();
    Ok(())
}

/// Takes the message. **On any error it is gone: throw away what it appended.** Such a part has no
/// final tag and never opens.
#[must_use]
pub struct BodyWriter {
    sealing: Sealing,
}

impl BodyWriter {
    /// Takes the next bytes of the message, cut anywhere, and appends what is ready of the body: at
    /// most 42 + 65,552 × ⌊(65,535 + `piece.len()`) / 65,536⌋ bytes.
    ///
    /// # Errors
    /// [`Error::Length`] if the message is longer than was named. [`Error::Encrypt`].
    pub fn write(mut self, piece: &[u8], seipd: &mut Vec<u8>) -> Result<Self, Error> {
        let came = self.sealing.came.saturating_add(piece.len() as u64);
        if came > self.sealing.lengths.message {
            return Err(Error::Length);
        }
        self.sealing.came = came;
        self.sealing.start(seipd)?;
        self.sealing.feed(piece, seipd)?;
        Ok(self)
    }

    /// The message has ended. Refuses a wrong length before the pad is drawn.
    ///
    /// # Errors
    /// [`Error::Length`] if the message is shorter than was named. [`Error::Encrypt`].
    pub fn end(self) -> Result<BodyTail, Error> {
        if self.sealing.came != self.sealing.lengths.message {
            return Err(Error::Length);
        }
        let pad = self.sealing.lengths.pad;
        let length = u32::try_from(pad).map_err(|_| Error::Encrypt)?;
        let [a, b, c, d] = length.to_be_bytes();
        Ok(BodyTail {
            sealing: self.sealing,
            header: [0xd5, 0xff, a, b, c, d],
            header_taken: 0,
            pad,
        })
    }
}

/// The Padding packet and the end of the body, one chunk at a time. **On any error it is gone: throw
/// away what was appended.**
#[must_use]
pub struct BodyTail {
    sealing: Sealing,
    header: [u8; 6],
    header_taken: usize,
    /// Bytes of the pad that are still to be drawn.
    pad: u64,
}

impl BodyTail {
    /// Appends at most one chunk with its tag, and with the last chunk the final tag: at most 65,568
    /// bytes, and 42 more if nothing of the body was appended before. `None` when done.
    ///
    /// # Errors
    /// [`Error::RandomSource`] if the pad cannot be drawn. [`Error::Encrypt`].
    pub fn next(mut self, seipd: &mut Vec<u8>) -> Result<Option<Self>, Error> {
        self.sealing.start(seipd)?;
        let header = self.header.get(self.header_taken..).unwrap_or_default();
        let left = self.sealing.take_in(header);
        self.header_taken = self.header.len().saturating_sub(left.len());

        let mut drawn = Zeroizing::new([0; 4096]);
        while self.header_taken == self.header.len() && self.pad > 0 {
            let now = usize::try_from(self.pad)
                .unwrap_or(usize::MAX)
                .min(self.sealing.room())
                .min(drawn.len());
            if now == 0 {
                break;
            }
            let part = drawn.get_mut(..now).ok_or(Error::Encrypt)?;
            (self.sealing.draw)(part)?;
            self.sealing.take_in(part);
            self.pad = self.pad.saturating_sub(now as u64);
        }

        if self.header_taken == self.header.len() && self.pad == 0 {
            self.sealing.finish(seipd)?;
            return Ok(None);
        }
        self.sealing.chunk(seipd)?;
        Ok(Some(self))
    }
}

#[cfg(test)]
mod tests;
