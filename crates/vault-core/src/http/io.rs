//! `hyper`'s reads, writes and timer over a `tokio` stream.

use std::io::{self, ErrorKind, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use hyper::rt::{self, ReadBufCursor};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Sleep, sleep, sleep_until};

/// Read at once.
const PIECE: usize = 8_192;
/// How long, and how far, a connection reads on after its last answer, so that the answer is not lost to a
/// reset. The values of card T12c1.
const LINGER: Duration = Duration::from_secs(1);
const LINGER_BYTES: usize = 65_536;

/// A stream whose writes end.
pub struct Io<S> {
    stream: S,
    longest_write: Duration,
    longest_answer: Duration,
    /// Runs while a write cannot go on.
    stalled: Option<Pin<Box<Sleep>>>,
    /// Runs from the first write until all is flushed. `hyper` flushes when it has nothing more to write, and has
    /// an answer that is in memory as a whole, so this is the time of one answer.
    answer: Option<Pin<Box<Sleep>>>,
    /// Set once the writing side is shut.
    linger: Option<Linger>,
}

struct Linger {
    end: Pin<Box<Sleep>>,
    bytes: usize,
}

impl<S> Io<S> {
    pub fn new(stream: S, longest_write: Duration, longest_answer: Duration) -> Self {
        Self {
            stream,
            longest_write,
            longest_answer,
            stalled: None,
            answer: None,
            linger: None,
        }
    }

    fn begin(&mut self) {
        let longest = self.longest_answer;
        self.answer.get_or_insert_with(|| Box::pin(sleep(longest)));
    }

    /// Fails a write that has waited too long, and one of an answer that takes too long as a whole. A write that goes
    /// on starts the first time again, and not the second.
    fn deadline<T>(
        &mut self,
        cx: &mut Context<'_>,
        write: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if let Some(answer) = &mut self.answer
            && answer.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(Err(ErrorKind::TimedOut.into()));
        }
        if write.is_ready() {
            self.stalled = None;
            return write;
        }
        let longest = self.longest_write;
        let stalled = self.stalled.get_or_insert_with(|| Box::pin(sleep(longest)));
        ready!(stalled.as_mut().poll(cx));
        Poll::Ready(Err(ErrorKind::TimedOut.into()))
    }
}

impl<S: AsyncRead + Unpin> rt::Read for Io<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut to: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        // One copy more than needed: to read into `to` itself takes `unsafe`.
        let mut piece = [0; PIECE];
        let mut piece = ReadBuf::new(&mut piece[..PIECE.min(to.remaining())]);
        ready!(Pin::new(&mut self.stream).poll_read(cx, &mut piece))?;
        to.put_slice(piece.filled());
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> rt::Write for Io<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        from: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.begin();
        let write = Pin::new(&mut self.stream).poll_write(cx, from);
        self.deadline(cx, write)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        from: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.begin();
        let write = Pin::new(&mut self.stream).poll_write_vectored(cx, from);
        self.deadline(cx, write)
    }

    /// Yes, whatever the stream says: otherwise `hyper` copies a whole answer once more, and drops the bytes that
    /// hold its share before they are sent. A stream without vectored writes takes the first piece of each.
    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flush = Pin::new(&mut self.stream).poll_flush(cx);
        ready!(self.deadline(cx, flush))?;
        self.answer = None;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.linger.is_none() {
            let shutdown = Pin::new(&mut self.stream).poll_shutdown(cx);
            ready!(self.deadline(cx, shutdown))?;
        }
        let Self { stream, linger, .. } = &mut *self;
        let linger = linger.get_or_insert_with(|| Linger {
            end: Box::pin(sleep(LINGER)),
            bytes: LINGER_BYTES,
        });
        while linger.bytes > 0 && linger.end.as_mut().poll(cx).is_pending() {
            let mut piece = [0; PIECE];
            let mut piece = ReadBuf::new(&mut piece[..PIECE.min(linger.bytes)]);
            let read = ready!(Pin::new(&mut *stream).poll_read(cx, &mut piece));
            if read.is_err() || piece.filled().is_empty() {
                break;
            }
            linger.bytes -= piece.filled().len();
        }
        Poll::Ready(Ok(()))
    }
}

/// `tokio`'s clock.
pub struct Timer;

struct Wait(Pin<Box<Sleep>>);

impl Future for Wait {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.0.as_mut().poll(cx)
    }
}

impl rt::Sleep for Wait {}

impl rt::Timer for Timer {
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn rt::Sleep>> {
        Box::pin(Wait(Box::pin(sleep(duration))))
    }

    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn rt::Sleep>> {
        Box::pin(Wait(Box::pin(sleep_until(deadline.into()))))
    }
}

#[cfg(test)]
mod tests;
