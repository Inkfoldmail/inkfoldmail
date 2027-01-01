//! TLS 1.3 in front of the API (card T20c5; SCR-112, decision 4). The key and the certificate are values from the caller:
//! nothing here reads a file or standard input.
//!
//! Not reviewed by a cryptographer. For disposable test keys only.

use std::future::Future;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};

use inkfold_config::Access;
use inkfold_obs::warn;
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::NoServerSessionStorage;
use rustls::sign::{CertifiedKey, SigningKey, SingleCertAndKey};
use rustls::version::TLS13;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use tokio_rustls::{Accept, TlsAcceptor};

use super::serve::Listener;

const HTTP: &[u8] = b"http/1.1";

/// How the `SubjectPublicKeyInfo` of an ECDSA key on P-256 begins, with the `04` of an uncompressed point; 64 bytes
/// follow. The whole head is looked at, so that a key on another curve is not taken for one (SCR-112, decision 3).
const P256: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

/// The key is not ECDSA on P-256, is not the certificate's, or the library cannot use one of the two. It does not say
/// more, because the bytes are secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

/// The key loaded, if it is ECDSA on P-256. The library takes the only copy of the bytes.
pub fn p256(key: PrivateKeyDer<'static>) -> Option<Arc<dyn SigningKey>> {
    let key = default_provider().key_provider.load_private_key(key).ok()?;
    let spki = key.public_key()?;
    (spki.len() == 91 && spki.starts_with(&P256)).then_some(key)
}

/// The settings of the listener: TLS 1.3, ALPN `http/1.1`, no client certificate, no resumption, no early data. The
/// name that the client asks for is not looked at, and dates of the certificate are not.
///
/// # Errors
/// As [`Refused`] says.
pub fn config(
    key: PrivateKeyDer<'static>,
    certificate: CertificateDer<'static>,
) -> Result<Arc<ServerConfig>, Refused> {
    let certified = CertifiedKey::new(vec![certificate], p256(key).ok_or(Refused)?);
    // An answer that says "unknown" is a refusal too.
    certified.keys_match().map_err(|_| Refused)?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13])
        .map_err(|_| Refused)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    config.alpn_protocols = vec![HTTP.to_vec()];
    // Both, so that no resumed session gets past a check of the handshake (card T38).
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    Ok(Arc::new(config))
}

/// Whether this version may show HTTP to clients under this access mode. Until card T38 has the check of a device's
/// certificate, a public install gets no listener (SCR-112, decision 4); this writes the line that says so.
pub fn mode_allows(access: Access) -> bool {
    match access {
        Access::Tailnet => true,
        Access::Public => {
            warn!(
                "the listener for clients is not opened: public mode needs a check of device certificates that this \
                 version does not have"
            );
            false
        }
    }
}

/// A bound listener and the TLS in front of it.
pub struct Tls {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
    /// Handshakes that failed, were given up at the deadline, or ended without `http/1.1`. No line is written for them
    /// (INV-7).
    failed: Arc<AtomicUsize>,
}

impl Tls {
    pub fn new(tcp: TcpListener, config: Arc<ServerConfig>) -> Self {
        Self {
            tcp,
            acceptor: TlsAcceptor::from(config),
            failed: Arc::default(),
        }
    }

    pub fn failed(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.failed)
    }
}

impl Listener for Tls {
    type Stream = Lazy;

    /// Takes the connection and returns at once: the handshake runs in [`Lazy`], in the task of the connection.
    async fn accept(&mut self) -> io::Result<(Lazy, SocketAddr)> {
        let (tcp, peer) = Listener::accept(&mut self.tcp).await?;
        let handshake = Box::new(self.acceptor.accept(tcp));
        let lazy = Lazy {
            state: State::Handshake(handshake),
            began: false,
            failed: self.failed(),
        };
        Ok((lazy, peer))
    }
}

/// A connection whose handshake runs when it is first read or written.
pub struct Lazy {
    state: State,
    /// Whether the handshake was ever run: a connection that is turned away unread is no failed one.
    began: bool,
    failed: Arc<AtomicUsize>,
}

/// The deadline of the connection ends a handshake by dropping it.
impl Drop for Lazy {
    fn drop(&mut self) {
        if self.began && matches!(self.state, State::Handshake(_)) {
            self.failed.fetch_add(1, Ordering::Relaxed);
        }
    }
}

enum State {
    Handshake(Box<Accept<TcpStream>>),
    Open(Box<TlsStream<TcpStream>>),
    Closed,
}

impl Lazy {
    /// The stream inside TLS, once the handshake is done. The error of a failed one is dropped: it can quote the peer.
    fn open(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut TlsStream<TcpStream>>> {
        if let State::Handshake(handshake) = &mut self.state {
            self.began = true;
            let done = ready!(Pin::new(handshake.as_mut()).poll(cx));
            self.state = match done {
                // `rustls` serves a client without a list, so the listener looks at what was agreed.
                Ok(stream) if stream.get_ref().1.alpn_protocol() == Some(HTTP) => {
                    State::Open(Box::new(stream))
                }
                _ => {
                    self.failed.fetch_add(1, Ordering::Relaxed);
                    State::Closed
                }
            };
        }
        Poll::Ready(match &mut self.state {
            State::Open(stream) => Ok(stream),
            _ => Err(ErrorKind::ConnectionAborted.into()),
        })
    }
}

impl AsyncRead for Lazy {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(ready!(self.get_mut().open(cx))?).poll_read(cx, buf)
    }
}

impl AsyncWrite for Lazy {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(ready!(self.get_mut().open(cx))?).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(ready!(self.get_mut().open(cx))?).poll_flush(cx)
    }

    /// A connection without a finished handshake is dropped as it is.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().state {
            State::Open(stream) => Pin::new(stream).poll_shutdown(cx),
            _ => Poll::Ready(Ok(())),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
