//! What stands behind the session. Cards T12b and T12c build it; the tests have fakes.

use tokio::io::{AsyncRead, AsyncWrite};

use crate::envelope::Envelope;

pub trait Recipients {
    /// `path` is what the client sent between `<` and `>`, without a source route, and never empty. It may
    /// hold any byte but CR and LF. Never `Postmaster` alone: that one is always accepted.
    async fn look_up(&mut self, path: &[u8]) -> Recipient;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recipient {
    Accepted,
    /// Unknown, or a killed alias.
    Unknown,
    /// No valid `KeyBundle`.
    NoKey,
}

pub trait Messages {
    /// A message that has begun. **Dropping it without [`Message::end`] abandons it**: it must not be stored.
    type Message: Message;

    // Question 2 in plan/status/T12a.md: it cannot refuse. Without room or a key, `Message::end` says so.
    async fn begin(&mut self, envelope: Envelope) -> Self::Message;
}

pub trait Message {
    /// The next bytes, never empty. The client is not read until this returns.
    async fn piece(&mut self, bytes: &[u8]);

    /// The message is complete. `Stored` means that it is safe on disk (B5.3): `250` is sent after it.
    async fn end(self) -> Outcome;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Stored,
    /// No valid `KeyBundle` for a recipient.
    NoKey,
    /// The caps on sealed size, or a full spool.
    NoRoom,
}

pub trait Upgrade {
    type Plain: Stream;
    type Secure: Stream;

    /// Whether TLS can start now. Asked before the client is told to go ahead.
    async fn ready(&mut self) -> bool;

    /// The handshake. `None` if it fails; the connection is then closed.
    async fn upgrade(&mut self, stream: Self::Plain) -> Option<Self::Secure>;
}

pub trait Stream: AsyncRead + AsyncWrite + Unpin {}
impl<S: AsyncRead + AsyncWrite + Unpin> Stream for S {}
