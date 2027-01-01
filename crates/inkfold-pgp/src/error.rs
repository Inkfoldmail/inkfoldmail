//! The refusals. None carries message data, key data or text from the library.

use std::fmt;
use std::io;

use crate::Subkey;

/// Why a call failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The caller's reader or writer failed.
    Io(io::ErrorKind),
    /// The operating system gave no randomness. Nothing was sealed.
    RandomSource,
    /// A message of 0 bytes is not staged.
    EmptyMessage,
    /// The library could not encrypt.
    Encrypt,
    /// No body of the length named holds a message of the length named. Nothing was sealed.
    Target,
    /// The message has not the length that was named.
    Length,
    /// The input is longer than [`crate::Budget::bytes`].
    BytesSpent,
    /// The input has more packets than [`crate::Budget::packets`].
    PacketsSpent,
    /// The input needs more levels than [`crate::Budget::depth`].
    DepthSpent,
    /// The bytes are not well-formed `OpenPGP`, are cut off, or fail authentication.
    Damaged,
    /// A packet that has no place where it stands.
    UnexpectedPacket,
    /// The message has no session-key packet.
    NoSessionKey,
    /// A session-key packet that is not version 6.
    SessionKeyVersion,
    /// A session-key packet for another algorithm than the two of [`Subkey`].
    SessionKeyAlgorithm,
    /// An encrypted body that is not version 2.
    BodyVersion,
    /// An encrypted body with another cipher than AES-256.
    Cipher,
    /// An encrypted body with another mode than OCB.
    Mode,
    /// A key packet that is not version 6.
    KeyVersion,
    /// A key packet for another algorithm than Ed25519 and the two of [`Subkey`].
    KeyAlgorithm,
    /// A signature packet in a key that is not version 6. A version 6 key makes no other.
    SignatureVersion,
    /// A subkey or a user id in a key that no signature follows.
    Unsigned,
    /// A secret key that is locked with a passphrase, in its primary key or in a subkey.
    LockedKey,
    /// A signature in the certificate does not verify, or the certificate is revoked.
    Certificate,
    /// The certificate has no usable encryption subkey of this kind.
    NoSubkey(Subkey),
    /// No session-key packet opens with this key: it is for another key, or it was changed.
    WrongKey,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Io(kind) => return write!(f, "reading or writing failed: {kind}"),
            Self::RandomSource => "the operating system gave no randomness",
            Self::EmptyMessage => "an empty message is not staged",
            Self::Encrypt => "encryption failed",
            Self::Target => "no body of the length named holds the message",
            Self::Length => "the message has not the length that was named",
            Self::BytesSpent => "the input is longer than the budget allows",
            Self::PacketsSpent => "the input has more packets than the budget allows",
            Self::DepthSpent => "the input is nested deeper than the budget allows",
            Self::Damaged => "the input is malformed, cut off or changed",
            Self::UnexpectedPacket => "a packet stands where it may not",
            Self::NoSessionKey => "the message has no session-key packet",
            Self::SessionKeyVersion => "a session-key packet is not version 6",
            Self::SessionKeyAlgorithm => "a session-key packet uses a refused algorithm",
            Self::BodyVersion => "the encrypted body is not version 2",
            Self::Cipher => "the encrypted body does not use AES-256",
            Self::Mode => "the encrypted body does not use OCB",
            Self::KeyVersion => "a key packet is not version 6",
            Self::KeyAlgorithm => "a key packet uses a refused algorithm",
            Self::SignatureVersion => "a signature packet in a key is not version 6",
            Self::Unsigned => "a subkey or a user id in a key has no signature",
            Self::LockedKey => "the secret key is locked with a passphrase",
            Self::Certificate => "the certificate is revoked or a signature in it is not valid",
            Self::NoSubkey(Subkey::MlKem768X25519) => {
                "the certificate has no usable ML-KEM-768+X25519 subkey"
            }
            Self::NoSubkey(Subkey::X25519) => "the certificate has no usable X25519 subkey",
            Self::WrongKey => "no session-key packet opens with this key",
        })
    }
}

impl std::error::Error for Error {}
