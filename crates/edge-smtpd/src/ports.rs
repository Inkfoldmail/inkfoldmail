//! What stands behind the session. Cards T12b and T12c build it; the tests have fakes.
//!
//! Every future is `Send`, so that the listener can give each connection a task on any runtime.

use std::fmt;
use std::net::IpAddr;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::envelope::Envelope;

pub trait Recipients: Send {
    /// `path` is what the client sent between `<` and `>`, without a source route, and never empty. It may
    /// hold any byte but CR and LF. Never `Postmaster` alone: that one is always accepted.
    fn look_up(&mut self, path: &[u8]) -> impl Future<Output = Recipient> + Send;

    /// The account behind bare `<Postmaster>`. The reply is `250` whatever this says (SCR-029, rule 11).
    fn postmaster(&mut self) -> impl Future<Output = Option<Account>> + Send;
}

/// The id of an account: 16 bytes, as `Answer::Account` gives them. `Debug` shows no byte (INV-7).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Account(pub [u8; 16]);

impl fmt::Debug for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Account")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recipient {
    Accepted(Account),
    /// Unknown, or a killed alias.
    Unknown,
    /// Not an address. Apart from [`Recipient::Unknown`], so that a later reply of its own is a change of one line.
    Syntax,
    /// The Directory has expired, or the clock cannot be read.
    Expired,
    /// No valid `KeyBundle`.
    NoKey,
}

pub trait Messages: Send {
    /// A message that has begun. **Dropping it without [`Message::end`] abandons it**: it must not be stored.
    type Message: Message;

    /// A `MAIL` was accepted, and its `250` waits for this. It cannot refuse. `hello` is the argument of the
    /// last `EHLO` or `HELO`, and `sender` is [`Envelope::sender`]; neither need be UTF-8. A `RSET`, `EHLO` or
    /// `HELO` that drops the transaction is not told: the next [`Messages::begin`] belongs to the last `MAIL`.
    fn mail(
        &mut self,
        peer: IpAddr,
        hello: &[u8],
        sender: &[u8],
    ) -> impl Future<Output = ()> + Send;

    /// It cannot refuse. Without room or a key, [`Message::end`] says so (SCR-029, rows 21 and 34).
    fn begin(&mut self, envelope: Envelope) -> impl Future<Output = Self::Message> + Send;
}

pub trait Message: Send {
    /// The next bytes, never empty. The client is not read until this returns. `Some`: the message will not be
    /// stored, and no more of it is taken. By `DATA` the reply comes at its end, by `BDAT` when this chunk ends
    /// (SCR-107, R4).
    fn piece(&mut self, bytes: &[u8]) -> impl Future<Output = Option<Outcome>> + Send;

    /// The message is complete. `Stored` means that it is safe on disk (B5.3): `250` is sent after it.
    fn end(self) -> impl Future<Output = Outcome> + Send;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Stored,
    /// No valid `KeyBundle` for a recipient.
    NoKey,
    /// The caps on sealed size, or a full spool.
    NoRoom,
    /// A broken limit, or no readable structure: `554 5.6.0` (SCR-107, R8).
    Refused,
    /// A blocked attachment, or a score of 15 or more: `550 5.7.1`.
    Policy,
    /// Ours: `451 4.3.0`.
    Failed,
}

pub trait Upgrade: Send {
    type Plain: Stream;
    type Secure: Stream;

    /// Whether TLS can start now. Asked before the client is told to go ahead.
    fn ready(&mut self) -> impl Future<Output = bool> + Send;

    /// The handshake. `None` if it fails; the connection is then closed.
    fn upgrade(&mut self, stream: Self::Plain)
    -> impl Future<Output = Option<Self::Secure>> + Send;
}

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> Stream for S {}
