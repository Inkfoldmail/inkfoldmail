//! The TLS of the link: `tokio-rustls` with `inkfold-evp`'s configuration, which has the pins.

use std::sync::Arc;

use inkfold_config::Link;
use inkfold_evp::{Pin, vault_side};
use rustls::pki_types::CertificateDer;
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use super::Key;

/// A TLS connection over its socket. A test can hold back what is written to it.
#[cfg(not(test))]
pub type Secured = TlsStream<TcpStream>;
#[cfg(test)]
pub type Secured = super::seam::Holding<TlsStream<TcpStream>>;

/// Who may bring mail, in the order of `link.edge_certificates`.
pub struct Pinned {
    acceptor: TlsAcceptor,
    edges: Vec<Pin>,
}

impl Pinned {
    pub fn new(link: &Link, key: Key) -> Option<Self> {
        let pin = |der: &Vec<u8>| Pin::of(&CertificateDer::from(der.as_slice())).ok();
        let edges: Vec<_> = link
            .edge_certificates
            .iter()
            .map(pin)
            .collect::<Option<_>>()?;
        let acceptor = TlsAcceptor::from(Arc::new(vault_side(edges.clone(), key).ok()?));
        Some(Self { acceptor, edges })
    }

    /// The handshake, and which edge it is. `None` closes the connection, and nothing is said of it.
    pub fn secure(&self, tcp: TcpStream) -> impl Future<Output = Option<(Secured, usize)>> + Send {
        let accept = self.acceptor.accept(tcp);
        let edges = self.edges.clone();
        async move {
            let stream = accept.await.ok()?;
            let shown = stream.get_ref().1.peer_certificates()?.first()?;
            let shown = Pin::of(shown).ok()?;
            let edge = edges.iter().position(|pin| *pin == shown)?;
            #[cfg(test)]
            let stream = super::seam::Holding(stream);
            Some((stream, edge))
        }
    }
}
