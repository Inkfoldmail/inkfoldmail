//! The pins of the link: who may be the vault, and who may bring mail (INV-9; SCR-083; card T15b1).
//!
//! Each side takes one public key, or on the vault's side one of a list, and judges the certificate of the other
//! side by its key alone. The handshake's signature then proves that the other side has that key.

use std::fmt;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, Resumption};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, NoServerSessionStorage, ParsedCertificate, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::version::TLS13;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error,
    PeerIncompatible, ServerConfig, SignatureScheme,
};

/// What stands before the 32 bytes of every Ed25519 key (RFC 8410).
const ED25519: [u8; 12] = [0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0];

/// The public key of one side: the whole DER of its `SubjectPublicKeyInfo`, compared byte for byte. It is an
/// Ed25519 key (SCR-083, decision 2, rule 6).
#[derive(Clone, PartialEq, Eq)]
pub struct Pin([u8; 44]);

impl Pin {
    /// # Errors
    ///
    /// [`PinRefused::Key`] if these are not the 12 fixed bytes of an Ed25519 key and 32 more.
    pub fn new(spki_der: &[u8]) -> Result<Self, PinRefused> {
        let pin = <[u8; 44]>::try_from(spki_der).map_err(|_| PinRefused::Key)?;
        if pin.starts_with(&ED25519) {
            Ok(Self(pin))
        } else {
            Err(PinRefused::Key)
        }
    }

    /// The key in a certificate. After the handshake, `Pin::of` the peer's first certificate says which pin fitted:
    /// it is the same parser over the same bytes as in the check.
    ///
    /// # Errors
    ///
    /// [`PinRefused::Certificate`] if the library cannot read the certificate, [`PinRefused::Key`] if the key in it
    /// is not an Ed25519 key.
    pub fn of(certificate: &CertificateDer<'_>) -> Result<Self, PinRefused> {
        let certificate =
            ParsedCertificate::try_from(certificate).map_err(|_| PinRefused::Certificate)?;
        Self::new(&certificate.subject_public_key_info())
    }
}

/// Without the key (INV-7).
impl fmt::Debug for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pin(..)")
    }
}

/// Why there is no pin or no configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinRefused {
    /// The certificate cannot be read, or the own one is missing.
    Certificate,
    /// The key is not an Ed25519 key in its one form.
    Key,
    /// The vault was given no edge.
    NoEdge,
    /// The own key is also a pin of the other side (SCR-055, section 3, condition 3).
    OwnKey,
    /// The TLS library does not take the settings.
    Library,
}

/// How the edge opens the link: it takes the one `vault` and shows `own`.
///
/// The name that the connection is made with is neither sent nor checked.
///
/// # Errors
///
/// The own certificate cannot be read, its key is not an Ed25519 key, or it is the pin of the vault.
pub fn edge_side(vault: Pin, own: Arc<CertifiedKey>) -> Result<ClientConfig, PinRefused> {
    let (own, pinned) = both(own, vec![vault])?;
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13])
        .map_err(|_| PinRefused::Library)?
        .dangerous()
        .with_custom_certificate_verifier(pinned)
        .with_client_cert_resolver(own);
    // A resumed session shows no certificate and calls no verifier (SCR-055, section 3, condition 2).
    config.resumption = Resumption::disabled();
    config.enable_sni = false;
    Ok(config)
}

/// How the vault takes the link: from any of `edges`, which must show a certificate, and it shows `own`.
///
/// # Errors
///
/// There is no edge, the own certificate cannot be read, its key is not an Ed25519 key, or it is the pin of an edge.
pub fn vault_side(edges: Vec<Pin>, own: Arc<CertifiedKey>) -> Result<ServerConfig, PinRefused> {
    if edges.is_empty() {
        return Err(PinRefused::NoEdge);
    }
    let (own, pinned) = both(own, edges)?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13])
        .map_err(|_| PinRefused::Library)?
        .with_client_cert_verifier(pinned)
        .with_cert_resolver(own);
    // No resumption, as in `edge_side`: a vault that kept sessions would take one without calling the verifier.
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    Ok(config)
}

/// What both sides need: the own certificate, and the check of the other one.
fn both(own: Arc<CertifiedKey>, pins: Vec<Pin>) -> Result<(Arc<Own>, Arc<Pinned>), PinRefused> {
    let certificate = own.cert.first().ok_or(PinRefused::Certificate)?;
    if pins.contains(&Pin::of(certificate)?) {
        return Err(PinRefused::OwnKey);
    }
    let algorithms = default_provider().signature_verification_algorithms;
    Ok((Arc::new(Own(own)), Arc::new(Pinned { pins, algorithms })))
}

/// The one certificate that this side shows. Its own type, because that of `rustls` prints it in `Debug`.
struct Own(Arc<CertifiedKey>);

impl fmt::Debug for Own {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Own(..)")
    }
}

impl ResolvesClientCert for Own {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

impl ResolvesServerCert for Own {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// The verifier of both sides. Ed25519 is the only scheme that it offers.
#[derive(Debug)]
struct Pinned {
    pins: Vec<Pin>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl Pinned {
    /// The only check of a pin. Gives the key that fitted.
    fn check(&self, certificate: &CertificateDer<'_>) -> Result<Pin, Error> {
        match Pin::of(certificate) {
            Ok(key) if self.pins.contains(&key) => Ok(key),
            Err(PinRefused::Certificate) => Err(CertificateError::BadEncoding.into()),
            _ => Err(CertificateError::ApplicationVerificationFailure.into()),
        }
    }

    /// Without this the pin proves nothing: anybody can show a certificate that they have seen. The key comes
    /// from `check` again, so from the same parser over the same bytes (SCR-083, decision 2, rule 4).
    fn check_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let Pin(key) = self.check(certificate)?;
        // Only the scheme that this side offers. The library would refuse another one too, but only because it
        // compares the algorithm with the key.
        if signed.scheme != SignatureScheme::ED25519 {
            return Err(CertificateError::BadSignature.into());
        }
        let key = SubjectPublicKeyInfoDer::from(&key[..]);
        verify_tls13_signature_with_raw_key(message, &key, signed, &self.algorithms)
    }
}

/// TLS 1.2 is off, so nothing asks. If something does: no.
fn no_tls12() -> Result<HandshakeSignatureValid, Error> {
    Err(PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig.into())
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(end_entity)
            .map(|_| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        no_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_signature(message, certificate, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

impl ClientCertVerifier for Pinned {
    /// No name: the edge has one certificate and shows it.
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(end_entity)
            .map(|_| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        no_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_signature(message, certificate, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[cfg(test)]
mod tests;
