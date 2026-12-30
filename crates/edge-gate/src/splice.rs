//! One connection: its `ClientHello`, and then its bytes, unchanged, to the far side and back. It writes no
//! byte of its own to either side (INV-13).

use std::future::poll_fn;
use std::io;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf, copy_bidirectional_with_sizes as copy,
};
use tokio::time::{Instant, sleep, timeout_at};

use crate::settings::Settings;
use crate::sni::{Answer, Budget, Reader};

/// How the wait for a `ClientHello` ended. No `Debug`: a server name goes into no output.
pub enum Hello {
    Named {
        name: Vec<u8>,
        /// Everything received so far.
        received: Vec<u8>,
    },
    /// The connection must be closed, and nobody is to blame.
    Close,
    /// The connection must be closed, and this counts towards a ban.
    Failed,
}

/// Reads until the server name is known. `accepted` is when the connection was accepted.
pub async fn hello(
    client: &mut (impl AsyncRead + Unpin),
    accepted: Instant,
    settings: &Settings,
) -> Hello {
    let budget = Budget::new(settings.hello_bytes, settings.hello_items);
    let mut reader = Reader::new(budget);
    // The reader refuses a ClientHello that does not fit.
    let mut received = vec![0; settings.hello_bytes];
    let mut held = 0;
    let deadline = accepted + settings.numbers.hello_deadline;
    loop {
        let room = received.get_mut(held..).unwrap_or_default();
        let read = match timeout_at(deadline, client.read(room)).await {
            Ok(Err(_) | Ok(0)) if held == 0 => return Hello::Close,
            Err(_) | Ok(Err(_) | Ok(0)) => return Hello::Failed,
            Ok(Ok(read)) => read,
        };
        held += read;
        match reader.read(received.get(..held).unwrap_or_default()) {
            Answer::More => {}
            Answer::Name(name) => {
                received.truncate(held);
                return Hello::Named { name, received };
            }
            Answer::NoName => return Hello::Close,
            Answer::NotTls | Answer::Malformed | Answer::OverBudget => return Hello::Failed,
        }
    }
}

/// Joins the two sides until both directions have ended, one fails, or no byte moves for `idle`. Both are
/// closed then. `received` is what the client has already sent.
pub async fn join<C, F>(client: C, received: Vec<u8>, far: F, settings: &Settings)
where
    C: AsyncRead + AsyncWrite + Unpin,
    F: AsyncRead + AsyncWrite + Unpin,
{
    let moved = AtomicU64::new(0);
    let mut client = Side {
        stream: client,
        first: received,
        given: 0,
        moved: &moved,
    };
    let mut far = Side {
        stream: far,
        first: Vec::new(),
        given: 0,
        moved: &moved,
    };
    let size = settings.copy_buffer;
    let mut copying = pin!(copy(&mut client, &mut far, size, size));
    let mut idle = pin!(sleep(settings.idle));
    poll_fn(|cx| {
        let before = moved.load(Ordering::Relaxed);
        if copying.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        if moved.load(Ordering::Relaxed) != before {
            idle.as_mut().reset(after(settings.idle));
        }
        idle.as_mut().poll(cx)
    })
    .await;
}

fn after(time: Duration) -> Instant {
    Instant::now() + time
}

/// A stream that gives `first` before what it reads, and counts the bytes that move.
struct Side<'a, S> {
    stream: S,
    first: Vec<u8>,
    given: usize,
    moved: &'a AtomicU64,
}

impl<S> Side<'_, S> {
    fn count(&self, bytes: usize) {
        self.moved.fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Side<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        into: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = into.filled().len();
        let first = self.first.get(self.given..).unwrap_or_default();
        if first.is_empty() {
            ready!(Pin::new(&mut self.stream).poll_read(cx, into))?;
        } else {
            let count = first.len().min(into.remaining());
            into.put_slice(first.get(..count).unwrap_or_default());
            self.given += count;
            if self.given == self.first.len() {
                self.first = Vec::new();
            }
        }
        self.count(into.filled().len() - before);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Side<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = ready!(Pin::new(&mut self.stream).poll_write(cx, bytes))?;
        self.count(written);
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
