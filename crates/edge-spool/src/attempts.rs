//! The attempts to bring the link to the vault up (card T15d4; SCR-055, section 6, "The edge", from Opening on).

use std::convert::Infallible;
use std::future::pending;
use std::time::Duration;

use inkfold_evp::{Backoff, Budget, EdgeToVault, First, Hello, PROTO, Welcome};
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::link::{Ended, Link, Port, Stream, within};

/// Opens one connection. The real one (TCP, a send buffer of 256 KiB, TLS) is another card's.
pub trait Connect: Sync {
    type Stream: Stream;

    /// Its time counts into the time for the start. Dropping it must give the connection up.
    fn connect(&self) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

/// What the operator should hear. No id, no address and no text from the wire (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// The vault speaks another version, so no link comes up until one side is upgraded.
    OtherVersion {
        ours: u16,
        vault: u16,
    },
    Ended(Ended),
}

/// Keeps one link to the vault up, for ever. `handshake` is the time from the call of `connect` to the last byte
/// of `Welcome`. `notice` must not block. If the caller drops the future, the connection is gone, and the next
/// call counts it as lost.
pub async fn keep_up(
    link: &mut Link,
    connect: &impl Connect,
    port: &impl Port,
    handshake: Duration,
    notice: &(impl Fn(Notice) + Sync),
) -> Infallible {
    let mut backoff = Backoff::default();
    // The vault's number that the operator has heard of.
    let mut told = None;
    loop {
        let started = within(Instant::now(), Some(handshake), greet(connect)).await;
        let mut failed = Instant::now();
        match started.flatten() {
            Some((stream, PROTO)) => {
                backoff.succeeded();
                told = None;
                let ended = link.serve(stream, port).await;
                failed = Instant::now();
                notice(Notice::Ended(ended));
            }
            Some((stream, vault)) => {
                drop(stream);
                if told.replace(vault) != Some(vault) {
                    notice(Notice::OtherVersion { ours: PROTO, vault });
                }
            }
            None => {}
        }
        backoff.failed();
        within(failed, Some(backoff.wait()), pending::<()>()).await;
    }
}

/// One attempt: the stream behind the vault's `Welcome`, and the number in it. `None` if it failed.
async fn greet<C: Connect>(connect: &C) -> Option<(C::Stream, u16)> {
    let mut stream = connect.connect().await.ok()?;
    let mut hello = Vec::new();
    let frame = EdgeToVault::Hello(Hello { proto: PROTO });
    frame.write(&mut hello).ok()?;
    stream.write_all(&hello).await.ok()?;
    stream.flush().await.ok()?;
    // Straight from the stream and only what `More` asks for: the next frame is the link's.
    let mut budget = Budget::new(8);
    let mut input = Vec::new();
    loop {
        match Welcome::read_first(&input, &mut budget).ok()? {
            First::Frame(welcome) => return Some((stream, welcome.proto)),
            First::More(more) => {
                let had = input.len();
                input.resize(had.saturating_add(more), 0);
                stream.read_exact(input.get_mut(had..)?).await.ok()?;
            }
        }
    }
}

#[cfg(test)]
mod tests;
