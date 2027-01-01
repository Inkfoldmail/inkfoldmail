//! Encrypts one received message while it arrives, and reads it back (SCR-107, R1; card T06b).
//! **Not reviewed by a cryptographer.**
//!
//! The bytes are the chunks and the final tag of an `OpenPGP` version 2 body with AES-256 and OCB in
//! chunks of 64 KiB (RFC 9580, 5.13.2), with no packet header, version byte or salt in front. There is
//! no recipient: the session key and the salt are drawn here and never leave these types. One key and
//! salt encrypt one message once.
//!
//! The library takes its input from a source that the writer and the reader fill piece by piece. A
//! source that is empty before the end of the message is an error, never an end.

use std::io::{self, BufRead, Read};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pgp::crypto::aead::{StreamDecryptor, StreamEncryptor};
use pgp::packet::SymEncryptedProtectedData;
use rand::TryRng;
use rand::rngs::SysRng;
use zeroize::Zeroizing;

use crate::message::{CHUNK, CIPHER, MODE};
use crate::{Budget, Error};

/// The plaintext of one chunk, in bytes.
const PLAIN: usize = CHUNK.as_byte_size() as usize;
const TAG: usize = 16;
/// One chunk with its tag.
const SEALED: usize = PLAIN + TAG;
/// The most of the staged bytes that a reader holds: two chunks with their tags.
const HELD: usize = 2 * SEALED;

type Secret = Zeroizing<[u8; 32]>;

/// What the library takes its input from. Its room is taken once and it never grows.
pub(crate) struct Source {
    bytes: Zeroizing<Vec<u8>>,
    at: usize,
    pub(crate) ended: bool,
}

impl Source {
    pub(crate) fn new(room: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::with_capacity(room)),
            at: 0,
            ended: false,
        }
    }

    pub(crate) fn held(&self) -> usize {
        self.bytes.len().saturating_sub(self.at)
    }

    /// Takes as much of `piece` as there is room for under `most`, and returns the rest.
    pub(crate) fn take_in<'p>(&mut self, piece: &'p [u8], most: usize) -> &'p [u8] {
        self.bytes.drain(..self.at);
        self.at = 0;
        let (now, rest) = piece.split_at(piece.len().min(most.saturating_sub(self.bytes.len())));
        self.bytes.extend_from_slice(now);
        rest
    }
}

impl BufRead for Source {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.held() == 0 && !self.ended {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(self.bytes.get(self.at..).unwrap_or_default())
    }

    fn consume(&mut self, amount: usize) {
        self.at = self.at.saturating_add(amount).min(self.bytes.len());
    }
}

impl Read for Source {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let count = self.fill_buf()?.read(out)?;
        self.consume(count);
        Ok(count)
    }
}

/// The writer's source, which it fills while the library holds it.
#[derive(Clone)]
pub(crate) struct Plaintext(pub(crate) Arc<Mutex<Source>>);

impl Plaintext {
    pub(crate) fn lock(&self) -> MutexGuard<'_, Source> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Read for Plaintext {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.lock().read(out)
    }
}

/// Encrypts one message, once. Dropping it wipes our copy of the key.
#[must_use]
pub struct StagingWriter {
    key: Secret,
    salt: Secret,
    plaintext: Plaintext,
    cipher: StreamEncryptor<Plaintext>,
    length: u64,
}

impl StagingWriter {
    /// Draws the key and the salt.
    ///
    /// # Errors
    /// [`Error::RandomSource`] if the system gives none.
    pub fn new() -> Result<Self, Error> {
        Self::drawn(&mut SysRng)
    }

    fn drawn(source: &mut impl TryRng) -> Result<Self, Error> {
        let mut key = Secret::default();
        let mut salt = Secret::default();
        for secret in [&mut key, &mut salt] {
            source
                .try_fill_bytes(secret.as_mut_slice())
                .map_err(|_| Error::RandomSource)?;
        }
        Self::with(key, salt)
    }

    /// Never public: a key and salt that a caller chose could encrypt two messages. Not `cfg(test)`,
    /// though the card says so: `drawn` is built on it.
    fn with(key: Secret, salt: Secret) -> Result<Self, Error> {
        let plaintext = Plaintext(Arc::new(Mutex::new(Source::new(PLAIN))));
        let cipher = SymEncryptedProtectedData::encrypt_seipdv2_stream(
            CIPHER,
            MODE,
            CHUNK,
            key.as_slice(),
            *salt,
            plaintext.clone(),
        )
        .map_err(|_| Error::Encrypt)?;
        Ok(Self {
            key,
            salt,
            plaintext,
            cipher,
            length: 0,
        })
    }

    /// Takes the next piece, of any size, and appends every chunk that is full now, each with its tag.
    ///
    /// # Errors
    /// [`Error::Encrypt`]. The writer is gone then, and what it appended is to be thrown away.
    pub fn write(mut self, mut piece: &[u8], staged: &mut Vec<u8>) -> Result<Self, Error> {
        self.length = self.length.saturating_add(piece.len() as u64);
        while !piece.is_empty() {
            let full = {
                let mut source = self.plaintext.lock();
                piece = source.take_in(piece, PLAIN);
                source.held() == PLAIN
            };
            if full {
                let start = staged.len();
                staged.resize(start.saturating_add(SEALED), 0);
                let out = staged.get_mut(start..).ok_or(Error::Encrypt)?;
                self.cipher.read_exact(out).map_err(|_| Error::Encrypt)?;
            }
        }
        Ok(self)
    }

    /// Appends the last chunk, if one is open, and the final tag.
    ///
    /// # Errors
    /// [`Error::EmptyMessage`], and nothing appended, if no byte of a message came. [`Error::Encrypt`].
    pub fn finish(mut self, staged: &mut Vec<u8>) -> Result<StagedMessage, Error> {
        if self.length == 0 {
            return Err(Error::EmptyMessage);
        }
        self.plaintext.lock().ended = true;
        self.cipher
            .read_to_end(staged)
            .map_err(|_| Error::Encrypt)?;
        Ok(StagedMessage {
            key: self.key,
            salt: self.salt,
            length: self.length,
        })
    }
}

/// The key, the salt and the length of one message that was staged. It can only read. Dropping it wipes
/// our copy of the key.
#[must_use]
pub struct StagedMessage {
    key: Secret,
    salt: Secret,
    length: u64,
}

impl StagedMessage {
    /// The bytes of the message, at least 1.
    #[must_use]
    pub fn length(&self) -> u64 {
        self.length
    }

    /// What the writer gave: length + 16 × ceil(length / 65,536) + 16.
    #[must_use]
    pub fn staged_length(&self) -> u64 {
        let tags = self.length.div_ceil(PLAIN as u64).saturating_add(1);
        self.length.saturating_add(tags.saturating_mul(TAG as u64))
    }

    /// One read, from the first byte.
    pub fn reader(&self) -> StagingReader<'_> {
        let cipher = StreamDecryptor::new_rfc9580(
            CIPHER,
            MODE,
            CHUNK,
            &self.salt,
            self.key.as_slice(),
            Source::new(HELD),
        );
        StagingReader {
            message: self,
            cipher: cipher.ok(),
            came: 0,
            given: 0,
        }
    }
}

/// One read. Nothing that it gave is the message before [`StagingReader::finish`] is `Ok`.
#[must_use]
pub struct StagingReader<'a> {
    message: &'a StagedMessage,
    cipher: Option<StreamDecryptor<Source>>,
    /// Staged bytes taken in.
    came: u64,
    /// Bytes of text given out.
    given: u64,
}

impl StagingReader<'_> {
    /// Takes the next staged bytes, cut anywhere, and appends the text of every chunk whose tag is
    /// right. Reserve the room of `text` first: a `Vec` that grows leaves a copy behind.
    ///
    /// # Errors
    /// [`Error::Damaged`] for a wrong tag and for a byte more than was staged; [`Error::BytesSpent`].
    pub fn read(
        mut self,
        mut staged: &[u8],
        text: &mut Zeroizing<Vec<u8>>,
        budget: &mut Budget,
    ) -> Result<Self, Error> {
        let total = self.message.staged_length();
        let count = staged.len() as u64;
        if count > total.saturating_sub(self.came) {
            return Err(Error::Damaged);
        }
        budget.bytes = budget.bytes.checked_sub(count).ok_or(Error::BytesSpent)?;
        while !staged.is_empty() {
            // A chunk is given once the reader has seen whether it is the last: with the next one.
            let chunks = self.given / PLAIN as u64;
            let ready = chunks
                .saturating_add(2)
                .saturating_mul(SEALED as u64)
                .min(total);
            let missing = ready.saturating_sub(self.came);
            let now = staged
                .len()
                .min(usize::try_from(missing).unwrap_or(usize::MAX));
            let (now, rest) = staged.split_at(now);
            staged = rest;
            self.came = self.came.saturating_add(now.len() as u64);
            let cipher = self.cipher.as_mut().ok_or(Error::Damaged)?;
            let source = cipher.get_mut().map_err(|_| Error::Damaged)?;
            if !source.take_in(now, HELD).is_empty() {
                return Err(Error::Damaged);
            }
            source.ended = self.came == total;
            if self.came == ready {
                self.open_chunks(text, ready == total)?;
            }
        }
        Ok(self)
    }

    /// The next chunk, or with `last` all that is left and the check of the final tag.
    fn open_chunks(&mut self, text: &mut Zeroizing<Vec<u8>>, last: bool) -> Result<(), Error> {
        let cipher = self.cipher.as_mut().ok_or(Error::Damaged)?;
        loop {
            let left = self.message.length.saturating_sub(self.given);
            let size = usize::try_from(left).map_or(PLAIN, |left| left.min(PLAIN));
            if size == 0 {
                break;
            }
            let start = text.len();
            text.resize(start.saturating_add(size), 0);
            let out = text.get_mut(start..).ok_or(Error::Damaged)?;
            if cipher.read_exact(out).is_err() {
                text.truncate(start);
                return Err(Error::Damaged);
            }
            self.given = self.given.saturating_add(size as u64);
            if !last {
                return Ok(());
            }
        }
        match cipher.read(&mut [0]) {
            Ok(0) => Ok(()),
            _ => Err(Error::Damaged),
        }
    }

    /// `Ok` only if every byte came and the final tag was right.
    ///
    /// # Errors
    /// [`Error::Damaged`] if bytes are missing.
    #[must_use = "without it a message that was cut off passes for whole"]
    pub fn finish(self) -> Result<(), Error> {
        // The last byte is taken in only by a `read` that checks the final tag, and a failed `read`
        // gives no reader back.
        if self.came == self.message.staged_length() {
            Ok(())
        } else {
            Err(Error::Damaged)
        }
    }
}

#[cfg(test)]
mod tests;
