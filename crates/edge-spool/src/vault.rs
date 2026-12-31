//! The connector to the vault (card T15g3b; SCR-055, sections 3, 5 and 6; SCR-083; SCR-084): TCP, TLS 1.3 to the one
//! pinned vault, and the signature of `edge-keyd`. No error and no `Debug` of it holds an address, a path or a key.
//!
//! **Not reviewed by a cryptographer.**

use std::fmt;
use std::net::SocketAddr;
use std::os::unix::net::UnixStream as BlockingUnixStream;
use std::path::PathBuf;
use std::sync::Arc;

use inkfold_evp::{Pin, PinRefused, SIGN_LINK_WAIT, edge_side};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{Error, OtherError};
use tokio::io;
use tokio::net::{TcpSocket, TcpStream, UnixStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::attempts::Connect;
use crate::signer::{LinkSigner, SignFailed};

/// SCR-055, section 5: without a limit the kernel may take megabytes at once, and a `Ping` waits behind them.
const SEND_BUFFER: u32 = 256 * 1024;

/// The vault of this edge, and `edge-keyd`, which signs for it.
pub struct Vault {
    address: SocketAddr,
    tls: TlsConnector,
    /// The same signer that is in `tls`. It has no stream but during a handshake.
    signer: Arc<LinkSigner>,
    daemon: PathBuf,
    daemon_uid: u32,
}

impl Vault {
    /// `vault` is the certificate that pins the vault and `own` the edge's. No connection is made here.
    ///
    /// # Errors
    ///
    /// What can never work: a certificate that cannot be read, a key that is not Ed25519, an own key that is the
    /// vault's.
    pub fn new(
        address: SocketAddr,
        vault: &CertificateDer<'_>,
        own: CertificateDer<'static>,
        daemon: PathBuf,
        daemon_uid: u32,
    ) -> Result<Self, PinRefused> {
        let signer = Arc::new(LinkSigner::new(SIGN_LINK_WAIT));
        // `new`, which does not compare: the key is in the daemon.
        let own = CertifiedKey::new(vec![own], Arc::clone(&signer) as _);
        let config = edge_side(Pin::of(vault)?, Arc::new(own))?;
        Ok(Self {
            address,
            tls: TlsConnector::from(Arc::new(config)),
            signer,
            daemon,
            daemon_uid,
        })
    }
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Vault(..)")
    }
}

/// A TCP socket to `address`, not connected yet.
fn tcp_socket(address: SocketAddr) -> io::Result<TcpSocket> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_send_buffer_size(SEND_BUFFER)?;
    Ok(socket)
}

/// For the signer, which waits in `write` and `read`.
fn blocking(daemon: UnixStream) -> io::Result<BlockingUnixStream> {
    let daemon = daemon.into_std()?;
    daemon.set_nonblocking(false)?;
    Ok(daemon)
}

impl Connect for Vault {
    type Stream = TlsStream<TcpStream>;

    async fn connect(&self) -> io::Result<Self::Stream> {
        let tcp = async { tcp_socket(self.address)?.connect(self.address).await };
        let tcp = tcp.await.map_err(|_| Step::Vault)?;
        let daemon = UnixStream::connect(&self.daemon).await;
        let daemon = daemon.map_err(|_| Step::Daemon)?;
        // Before the first byte (SCR-059, S6).
        if !daemon
            .peer_cred()
            .is_ok_and(|peer| peer.uid() == self.daemon_uid)
        {
            return Err(Step::DaemonUid.into());
        }
        let daemon = blocking(daemon).map_err(|_| Step::Stream)?;
        // Until the handshake has ended. It and the connection live in this future alone, so that both are gone
        // before the next `hand`.
        let _handed = self.signer.hand(daemon);
        let name = ServerName::from(self.address.ip());
        let stream = self.tls.connect(name, tcp).await;
        stream.map_err(|error| Step::of_handshake(&error).into())
    }
}

/// The step of an attempt that failed. It travels as the inner error of the `io::Error`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// TCP to the vault.
    Vault,
    /// The connection to the daemon's socket.
    Daemon,
    /// The other side of that socket is not `edge-keyd`.
    DaemonUid,
    /// The stream to the daemon could not be made blocking.
    Stream,
    Sign(SignFailed),
    /// Every other failure of the handshake.
    Handshake,
}

impl Step {
    fn of_handshake(error: &io::Error) -> Self {
        let tls = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Error>());
        match tls {
            Some(Error::Other(OtherError(inner))) => inner
                .downcast_ref::<SignFailed>()
                .map_or(Self::Handshake, |failed| Self::Sign(*failed)),
            _ => Self::Handshake,
        }
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vault => f.write_str("no connection to the vault"),
            Self::Daemon => f.write_str("no connection to the key daemon"),
            Self::DaemonUid => f.write_str("the key daemon has the wrong user"),
            Self::Stream => f.write_str("no blocking stream to the key daemon"),
            Self::Sign(failed) => failed.fmt(f),
            Self::Handshake => f.write_str("the TLS handshake with the vault failed"),
        }
    }
}

impl std::error::Error for Step {}

impl From<Step> for io::Error {
    fn from(step: Step) -> Self {
        Self::other(step)
    }
}

#[cfg(test)]
pub mod tests;
