//! The TLS of the link: `inkfold-evp`'s configuration with the pins, and the few lines that run it over a `tokio`
//! socket. `tokio-rustls` is not used: no text grants it to `vault-core` with this card.

use std::future::poll_fn;
use std::io::{self, ErrorKind, Read, Write};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use inkfold_config::Link;
use inkfold_evp::{Pin as Pinning, vault_side};
use rustls::ServerConnection;
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::Key;

/// Who may bring mail, in the order of `link.edge_certificates`.
pub struct Pinned {
    config: Arc<rustls::ServerConfig>,
    edges: Vec<Pinning>,
}

impl Pinned {
    pub fn new(link: &Link, key: Key) -> Option<Self> {
        let pin = |der: &Vec<u8>| Pinning::of(&CertificateDer::from(der.as_slice())).ok();
        let edges: Vec<_> = link
            .edge_certificates
            .iter()
            .map(pin)
            .collect::<Option<_>>()?;
        let config = Arc::new(vault_side(edges.clone(), key).ok()?);
        Some(Self { config, edges })
    }

    /// The handshake, and which edge it is. `None` closes the connection, and nothing is said of it.
    pub fn secure(&self, tcp: TcpStream) -> impl Future<Output = Option<(Secured, usize)>> + Send {
        let tls = ServerConnection::new(Arc::clone(&self.config)).ok();
        let stream = tls.map(|tls| Secured {
            tcp,
            tls,
            closing: false,
        });
        let edges = self.edges.clone();
        async move {
            let mut stream = stream?;
            poll_fn(|context| stream.poll_handshake(context))
                .await
                .ok()?;
            let shown = stream.tls.peer_certificates()?.first()?;
            let shown = Pinning::of(shown).ok()?;
            let edge = edges.iter().position(|pin| *pin == shown)?;
            Some((stream, edge))
        }
    }
}

/// A TLS connection over its socket.
pub struct Secured {
    tcp: TcpStream,
    tls: ServerConnection,
    closing: bool,
}

/// The socket as the TLS library wants it: what would wait is `WouldBlock`, and the task is woken.
struct Io<'a, 'b> {
    tcp: Pin<&'a mut TcpStream>,
    context: &'a mut Context<'b>,
}

impl Read for Io<'_, '_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut buffer = ReadBuf::new(buffer);
        match self.tcp.as_mut().poll_read(self.context, &mut buffer) {
            Poll::Ready(done) => done.map(|()| buffer.filled().len()),
            Poll::Pending => Err(ErrorKind::WouldBlock.into()),
        }
    }
}

impl Write for Io<'_, '_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self.tcp.as_mut().poll_write(self.context, bytes) {
            Poll::Ready(done) => done,
            Poll::Pending => Err(ErrorKind::WouldBlock.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn waits<T>(done: io::Result<T>) -> Poll<io::Result<T>> {
    match done {
        Err(error) if error.kind() == ErrorKind::WouldBlock => Poll::Pending,
        done => Poll::Ready(done),
    }
}

impl Secured {
    /// Writes all that the library has for the peer.
    fn poll_send(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tls.wants_write() {
            let tcp = Pin::new(&mut self.tcp);
            if ready!(waits(self.tls.write_tls(&mut Io { tcp, context })))? == 0 {
                return Poll::Ready(Err(ErrorKind::WriteZero.into()));
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Takes what has arrived into the library. 0: the peer has closed.
    fn poll_take(&mut self, context: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let tcp = Pin::new(&mut self.tcp);
        let taken = ready!(waits(self.tls.read_tls(&mut Io { tcp, context })))?;
        if let Err(error) = self.tls.process_new_packets() {
            // The alert, if the socket takes it at once.
            let _sent = self.poll_send(context);
            return Poll::Ready(Err(io::Error::new(ErrorKind::InvalidData, error)));
        }
        Poll::Ready(Ok(taken))
    }

    fn poll_handshake(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tls.is_handshaking() {
            ready!(self.poll_send(context))?;
            if self.tls.is_handshaking() && ready!(self.poll_take(context))? == 0 {
                return Poll::Ready(Err(ErrorKind::UnexpectedEof.into()));
            }
        }
        self.poll_send(context)
    }
}

impl AsyncRead for Secured {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match self.tls.reader().read(buffer.initialize_unfilled()) {
                Ok(read) => {
                    buffer.advance(read);
                    return Poll::Ready(Ok(()));
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
            // What the library owes the peer goes if it can; reading does not wait for it.
            if let Poll::Ready(Err(error)) = self.poll_send(context) {
                return Poll::Ready(Err(error));
            }
            ready!(self.poll_take(context))?;
        }
    }
}

impl AsyncWrite for Secured {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        #[cfg(test)]
        if super::seam::writes_are_held() {
            return Poll::Pending;
        }
        // Only when all before it is gone, so the library's buffer stays small.
        ready!(self.poll_send(context))?;
        let taken = self.tls.writer().write(bytes)?;
        if let Poll::Ready(Err(error)) = self.poll_send(context) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(taken))
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(context))?;
        Pin::new(&mut self.tcp).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closing {
            self.closing = true;
            self.tls.send_close_notify();
        }
        ready!(self.poll_send(context))?;
        Pin::new(&mut self.tcp).poll_shutdown(context)
    }
}
