//! The accept loop: one task for each connection (B5.1). It does not bind, and does not choose the runtime.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use inkfold_obs::warn;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;

use crate::ports::{Messages, Recipients, Stream, Upgrade};
use crate::session::{Settings, serve};

/// The wait after an `accept` that failed. A starting value (the CTO, 2026-12-29).
const ACCEPT_PAUSE: Duration = Duration::from_secs(1);

/// A bound listener. The tests put one in its place that names other peers, or that fails.
pub trait Listener {
    type Stream: Stream + 'static;

    fn accept(&mut self) -> impl Future<Output = io::Result<(Self::Stream, IpAddr)>> + Send;
}

impl Listener for TcpListener {
    type Stream = TcpStream;

    async fn accept(&mut self) -> io::Result<(TcpStream, IpAddr)> {
        let (stream, peer) = TcpListener::accept(self).await?;
        Ok((stream, peer.ip()))
    }
}

/// Accepts connections and serves each in a task of its own. `ports` makes what stands behind one session.
/// If this is dropped, the sessions that are open go on.
pub async fn listen<L, R, M, U>(
    mut listener: L,
    settings: Arc<Settings>,
    mut ports: impl FnMut() -> (R, M, U),
) -> !
where
    L: Listener,
    R: Recipients + 'static,
    M: Messages + 'static,
    U: Upgrade<Plain = L::Stream> + 'static,
{
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            warn!("accept failed");
            sleep(ACCEPT_PAUSE).await;
            continue;
        };
        let settings = Arc::clone(&settings);
        let (mut recipients, mut messages, mut upgrade) = ports();
        tokio::spawn(async move {
            serve(
                &settings,
                peer,
                stream,
                &mut recipients,
                &mut messages,
                &mut upgrade,
            )
            .await;
        });
    }
}

#[cfg(test)]
mod tests;
