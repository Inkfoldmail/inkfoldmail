//! TLS to another server, and the file of trusted roots (SCR-109, sections 1, 3 and 4; card T23b4b).
//!
//! Every hello offers TLS 1.3 and 1.2, and the key-exchange groups that are named here. Nothing here connects,
//! waits or logs, and nothing goes on after a handshake that failed.

use std::fmt;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::sync::Arc;

use inkfold_mta::TlsRequirement;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, WantsClientCert};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, DnsName, ServerName, UnixTime};
use rustls::version::{TLS12, TLS13};
use rustls::{
    ClientConfig, ConfigBuilder, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
    WantsVerifier,
};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::client::Stream;

/// A longer file of roots is refused, and not read past one byte more.
const LIMIT: u64 = 1_048_576;

/// The public certificate authorities that `Pkix` checks a chain to.
pub struct Roots(Arc<RootCertStore>);

/// The number of certificates and nothing of them (INV-7).
impl fmt::Debug for Roots {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Roots({})", self.0.len())
    }
}

/// Why there are no roots, and so no start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootsRefused {
    Missing,
    Unreadable,
    TooLong,
    NoCertificate,
}

/// Reads the file of roots, once and before the process confines itself. The second number is how many sections
/// could not be read.
///
/// # Errors
///
/// [`RootsRefused`]: the file is missing, cannot be read, is longer than 1 MiB or gives no certificate.
pub fn read_roots(file: &Path) -> Result<(Roots, usize), RootsRefused> {
    let opened = File::open(file).map_err(|error| match error.kind() {
        ErrorKind::NotFound => RootsRefused::Missing,
        _ => RootsRefused::Unreadable,
    })?;
    let mut pem = Vec::new();
    let read = opened.take(LIMIT + 1).read_to_end(&mut pem);
    let length = read.map_err(|_| RootsRefused::Unreadable)?;
    if length as u64 > LIMIT {
        return Err(RootsRefused::TooLong);
    }
    let mut unread = 0;
    let certificates: Vec<_> = CertificateDer::pem_slice_iter(&pem)
        .filter_map(|section| section.inspect_err(|_| unread += 1).ok())
        .collect();
    let mut roots = RootCertStore::empty();
    let (taken, ignored) = roots.add_parsable_certificates(certificates);
    if taken == 0 {
        return Err(RootsRefused::NoCertificate);
    }
    Ok((Roots(Arc::new(roots)), unread + ignored))
}

/// The two configurations: one checks the certificate, the other does not.
pub struct Client {
    checked: Arc<ClientConfig>,
    unchecked: Arc<ClientConfig>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Client(..)")
    }
}

/// `rustls` does not take the settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Library;

impl Client {
    /// # Errors
    ///
    /// [`Library`].
    pub fn new(roots: &Roots) -> Result<Self, Library> {
        let algorithms = default_provider().signature_verification_algorithms;
        Ok(Self {
            checked: config(|builder| builder.with_root_certificates(Arc::clone(&roots.0)))?,
            unchecked: config(|builder| {
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(NotChecked(algorithms)))
            })?,
        })
    }

    /// The handshake of one connection, as `transact` takes it: `|stream| client.shake(requirement, host, stream)`.
    /// `None` if it does not meet `requirement`; the two DANE results are refused without a byte.
    ///
    /// It has no wait: the wait is `transact`'s.
    pub async fn shake<S: Stream>(
        &self,
        requirement: TlsRequirement,
        host: &str,
        stream: S,
    ) -> Option<TlsStream<S>> {
        // Every requirement is written out, so that a new one does not compile until somebody decides it.
        let config = match requirement {
            TlsRequirement::Pkix => &self.checked,
            TlsRequirement::Unauthenticated | TlsRequirement::Opportunistic => &self.unchecked,
            TlsRequirement::Dane | TlsRequirement::DaneAndPkix => return None,
        };
        let name = server_name(host)?;
        let connector = TlsConnector::from(Arc::clone(config));
        connector
            .connect(ServerName::DnsName(name), stream)
            .await
            .ok()
    }
}

/// `host` as the name of a server, one final dot dropped. A name and never an address (SCR-109, section 5, (b)).
/// The fetch asks this before it looks a name up.
pub(crate) fn server_name(host: &str) -> Option<DnsName<'static>> {
    let host = host.strip_suffix('.').unwrap_or(host);
    DnsName::try_from(host.to_owned()).ok()
}

/// All that the two configurations share.
fn config(
    verified: impl FnOnce(
        ConfigBuilder<ClientConfig, WantsVerifier>,
    ) -> ConfigBuilder<ClientConfig, WantsClientCert>,
) -> Result<Arc<ClientConfig>, Library> {
    let provider = CryptoProvider {
        // The first is preferred. No cargo feature decides it.
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::SECP384R1,
            kx_group::X25519,
            kx_group::SECP256R1,
        ],
        ..default_provider()
    };
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13, &TLS12])
        .map_err(|_| Library)?;
    let mut config = verified(builder).with_no_client_auth();
    // Every connection shows a certificate, and under `Pkix` none passes on an older check.
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

/// The certificate is not checked: not who it belongs to. The handshake's signature is, against its key, so the
/// server holds that key (SCR-109, section 4).
#[derive(Debug)]
struct NotChecked(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for NotChecked {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, certificate, signed, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, certificate, signed, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

#[cfg(test)]
mod tests;
