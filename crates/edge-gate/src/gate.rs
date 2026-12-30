//! The accept loop, and one task for each connection that the limits admit.

use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::{Instant, sleep, timeout};

use crate::clock;
use crate::limits::Limits;
use crate::settings::Settings;
use crate::splice::{Hello, hello, join};

/// The wait after an `accept` that failed, unless the error is about one connection only. As in `edge-smtpd`.
const ACCEPT_PAUSE: Duration = Duration::from_secs(1);

/// How many connections may wait to be accepted. A number of card T39b, confirmed by the CTO.
const BACKLOG: u32 = 128;

/// Listens on `socket`, which is bound, and serves until it is dropped. It returns only if it cannot listen.
pub async fn run(socket: TcpSocket, settings: Settings) -> io::Error {
    match socket.listen(BACKLOG) {
        Ok(listener) => listen(listener, settings).await,
        Err(error) => error,
    }
}

/// A bound listener. The tests put one in its place that names other peers, or that fails.
trait Listener {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    async fn accept(&mut self) -> io::Result<(Self::Stream, IpAddr)>;
}

impl Listener for TcpListener {
    type Stream = TcpStream;

    async fn accept(&mut self) -> io::Result<(TcpStream, IpAddr)> {
        let (stream, peer) = TcpListener::accept(self).await?;
        Ok((stream, peer.ip()))
    }
}

async fn listen(mut listener: impl Listener, settings: Settings) -> ! {
    let limits = Arc::new(Mutex::new(Limits::new(settings.numbers)));
    let settings = Arc::new(settings);
    loop {
        let (client, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            // One connection has failed. A pause would let its peer hold up all the others.
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionAborted
                        | ErrorKind::ConnectionReset
                        | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => {
                sleep(ACCEPT_PAUSE).await;
                continue;
            }
        };
        let accepted = Instant::now();
        // Dropping the stream closes the connection, and nothing has been read or written.
        let Some(place) = Place::take(&limits, peer) else {
            continue;
        };
        let settings = Arc::clone(&settings);
        tokio::spawn(async move {
            serve(client, accepted, &place, &settings, TcpStream::connect).await;
        });
    }
}

/// One connection. `connect` opens the far side.
async fn serve<C, F, O>(
    mut client: C,
    accepted: Instant,
    place: &Place,
    settings: &Settings,
    connect: impl FnOnce(SocketAddr) -> O,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    F: AsyncRead + AsyncWrite + Unpin,
    O: Future<Output = io::Result<F>>,
{
    let (name, received) = match hello(&mut client, accepted, settings).await {
        Hello::Named { name, received } => (name, received),
        Hello::Close => return,
        Hello::Failed => return place.failed(),
    };
    let far = settings.vault_names.address(&name);
    let far = far.unwrap_or(settings.public);
    if let Ok(Ok(far)) = timeout(settings.connect_deadline, connect(far)).await {
        join(client, received, far, settings).await;
    }
}

/// The place of one admitted connection. Dropping it frees the place.
struct Place {
    limits: Arc<Mutex<Limits>>,
    peer: IpAddr,
}

impl Place {
    fn take(limits: &Arc<Mutex<Limits>>, peer: IpAddr) -> Option<Self> {
        let limits = Arc::clone(limits);
        lock(&limits).admit(peer, clock::now()).then_some(())?;
        Some(Self { limits, peer })
    }

    fn failed(&self) {
        lock(&self.limits).failed(self.peer, clock::now());
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        lock(&self.limits).closed(self.peer);
    }
}

fn lock(limits: &Mutex<Limits>) -> MutexGuard<'_, Limits> {
    // Nothing can panic between two changes, so the counts are right even then.
    limits.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
