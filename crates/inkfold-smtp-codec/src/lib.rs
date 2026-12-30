#![forbid(unsafe_code)]
#![no_std]
//! The server side of SMTP framing: turns the bytes of a client on port 25 into commands and message
//! data (spec B5.1). `core` only: no allocation, no I/O, no clock, no dependencies.
//!
//! `ReplyReader` is the one part for the client side: it reads what another server answers. `mailbox` takes
//! the address of a recipient apart.
//!
//! `SPEC.md` next to this crate says what it promises and what it leaves to the session.
//!
//! No type that holds client bytes implements `Debug`, so that an address cannot reach a log by
//! accident (INV-7).

mod budget;
mod codec;
mod command;
mod error;
mod mailbox;
mod reply;

pub use budget::Budget;
pub use codec::{COMMAND_LINE, Codec, Event};
pub use command::{Command, Envelope, Parameter};
pub use error::Error;
pub use mailbox::{Mailbox, MailboxError, mailbox};
pub use reply::{EnhancedCode, REPLY_LINE, ReplyError, ReplyLine, ReplyReader};
